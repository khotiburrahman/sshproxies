package limiter

import (
	"context"
	"errors"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/khotiburrahman/sshproxies/internal/config"
)

var (
	ErrIPBlocked = errors.New("IP internal diblokir oleh aturan limiter")
)

// tokenBucket membagikan jatah bandwidth secara ketat per IP (akumulasi hutang token),
// sehingga seluruh koneksi paralel dari satu IP tetap terkunci pada total limit yang ditentukan.
type tokenBucket struct {
	rateBps atomic.Int64 // bytes per second (0 = unlimited)

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func newTokenBucket(kbps int) *tokenBucket {
	tb := &tokenBucket{last: time.Now()}
	tb.SetKBps(kbps)
	return tb
}

func (tb *tokenBucket) SetKBps(kbps int) {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	if kbps <= 0 {
		tb.rateBps.Store(0)
		tb.tokens = 0
		tb.last = time.Now()
		return
	}

	newRate := int64(kbps) * 1024
	tb.rateBps.Store(newRate)
	maxBurst := float64(newRate) * 0.5
	if tb.tokens > maxBurst {
		tb.tokens = maxBurst
	}
	if tb.last.IsZero() {
		tb.last = time.Now()
	}
}

func (tb *tokenBucket) Wait(ctx context.Context, n int) error {
	rate := tb.rateBps.Load()
	if rate <= 0 || n <= 0 {
		return nil
	}

	tb.mu.Lock()
	now := time.Now()
	if tb.last.IsZero() {
		tb.last = now
	}
	elapsed := now.Sub(tb.last).Seconds()
	if elapsed > 0 {
		tb.tokens += elapsed * float64(rate)
		maxBurst := float64(rate) * 0.5
		if maxBurst < 8192 {
			maxBurst = 8192
		}
		if tb.tokens > maxBurst {
			tb.tokens = maxBurst
		}
		tb.last = now
	}

	tb.tokens -= float64(n)
	if tb.tokens >= 0 {
		tb.mu.Unlock()
		return nil
	}

	deficit := -tb.tokens
	waitDur := time.Duration((deficit / float64(rate)) * float64(time.Second))
	tb.mu.Unlock()

	if waitDur <= 0 {
		return nil
	}

	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		// Kembalikan token yang tidak jadi dipakai jika koneksi batal
		tb.mu.Lock()
		tb.tokens += float64(n)
		tb.mu.Unlock()
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type ipEntry struct {
	blocked     bool
	dlBucket    *tokenBucket
	ulBucket    *tokenBucket
	activeConns map[net.Conn]struct{}
	rxBytes     atomic.Uint64
	txBytes     atomic.Uint64
	lastSeen    atomic.Int64
}

type ClientStat struct {
	IP           string `json:"ip"`
	Name         string `json:"name"`
	Blocked      bool   `json:"blocked"`
	DownloadKBps int    `json:"download_kbps"`
	UploadKBps   int    `json:"upload_kbps"`
	ActiveConns  int    `json:"active_conns"`
	RxBytes      uint64 `json:"rx_bytes"`
	TxBytes      uint64 `json:"tx_bytes"`
}

type Manager struct {
	cfgMgr *config.Manager

	mu      sync.RWMutex
	entries map[string]*ipEntry
}

func NewManager(cfgMgr *config.Manager) *Manager {
	m := &Manager{
		cfgMgr:  cfgMgr,
		entries: make(map[string]*ipEntry),
	}
	m.SyncRules()
	return m
}

func resolveRule(ip string, ruleMap map[string]config.IPRule, def config.DefaultIPRule) config.IPRule {
	if r, ok := ruleMap[ip]; ok {
		return r
	}
	return config.IPRule{
		IP:           ip,
		Blocked:      def.Blocked,
		DownloadKBps: def.DownloadKBps,
		UploadKBps:   def.UploadKBps,
	}
}

// SyncRules memperbarui aturan limit & block secara real-time tanpa restart
func (m *Manager) SyncRules() {
	cfg := m.cfgMgr.Get()
	defRule := cfg.DefaultIPRule
	ruleMap := make(map[string]config.IPRule, len(cfg.IPRules))
	for _, r := range cfg.IPRules {
		if r.IP != "" {
			ruleMap[r.IP] = r
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for ip, rule := range ruleMap {
		ent, ok := m.entries[ip]
		if !ok {
			ent = &ipEntry{
				dlBucket:    newTokenBucket(rule.DownloadKBps),
				ulBucket:    newTokenBucket(rule.UploadKBps),
				activeConns: make(map[net.Conn]struct{}),
			}
			m.entries[ip] = ent
		}
		ent.blocked = rule.Blocked
		ent.dlBucket.SetKBps(rule.DownloadKBps)
		ent.ulBucket.SetKBps(rule.UploadKBps)

		// Jika IP diblokir, putuskan seluruh koneksi TCP aktif seketika
		if ent.blocked {
			for c := range ent.activeConns {
				_ = c.Close()
			}
			clear(ent.activeConns)
		}
	}

	// Terapkan aturan default (limit / block) untuk IP yang tidak ada di daftar aturan
	for ip, ent := range m.entries {
		if _, exists := ruleMap[ip]; !exists {
			ent.blocked = defRule.Blocked
			ent.dlBucket.SetKBps(defRule.DownloadKBps)
			ent.ulBucket.SetKBps(defRule.UploadKBps)

			if ent.blocked {
				for c := range ent.activeConns {
					_ = c.Close()
				}
				clear(ent.activeConns)
			}
		}
	}
}

func (m *Manager) getOrCreate(ip string) *ipEntry {
	m.mu.RLock()
	ent, ok := m.entries[ip]
	m.mu.RUnlock()
	if ok {
		ent.lastSeen.Store(time.Now().Unix())
		return ent
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if ent, ok = m.entries[ip]; ok {
		ent.lastSeen.Store(time.Now().Unix())
		return ent
	}

	cfg := m.cfgMgr.Get()
	var rule config.IPRule
	found := false
	for _, r := range cfg.IPRules {
		if r.IP == ip {
			rule = r
			found = true
			break
		}
	}
	if !found {
		rule = config.IPRule{
			IP:           ip,
			Blocked:      cfg.DefaultIPRule.Blocked,
			DownloadKBps: cfg.DefaultIPRule.DownloadKBps,
			UploadKBps:   cfg.DefaultIPRule.UploadKBps,
		}
	}

	ent = &ipEntry{
		blocked:     rule.Blocked,
		dlBucket:    newTokenBucket(rule.DownloadKBps),
		ulBucket:    newTokenBucket(rule.UploadKBps),
		activeConns: make(map[net.Conn]struct{}),
	}
	ent.lastSeen.Store(time.Now().Unix())
	m.entries[ip] = ent
	return ent
}

func (m *Manager) IsBlocked(ip string) bool {
	if ip == "" {
		return false
	}
	ent := m.getOrCreate(ip)
	m.mu.RLock()
	blocked := ent.blocked
	m.mu.RUnlock()
	return blocked
}

func (m *Manager) RegisterConn(ip string, conn net.Conn) bool {
	if ip == "" {
		return true
	}
	ent := m.getOrCreate(ip)
	m.mu.Lock()
	defer m.mu.Unlock()
	if ent.blocked {
		return false
	}
	ent.activeConns[conn] = struct{}{}
	return true
}

func (m *Manager) UnregisterConn(ip string, conn net.Conn) {
	if ip == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if ent, ok := m.entries[ip]; ok {
		delete(ent.activeConns, conn)
	}
}

// CopyWithLimit menyalin data antar socket sambil menerapkan limit bandwidth per IP
func (m *Manager) CopyWithLimit(ctx context.Context, dst io.Writer, src io.Reader, clientIP string, isDownload bool) (int64, error) {
	ent := m.getOrCreate(clientIP)
	buf := make([]byte, 4096)
	var total int64

	for {
		m.mu.RLock()
		blocked := ent.blocked
		m.mu.RUnlock()
		if blocked {
			return total, ErrIPBlocked
		}

		nr, er := src.Read(buf)
		if nr > 0 {
			if isDownload {
				if err := ent.dlBucket.Wait(ctx, nr); err != nil {
					return total, err
				}
				ent.rxBytes.Add(uint64(nr))
			} else {
				if err := ent.ulBucket.Wait(ctx, nr); err != nil {
					return total, err
				}
				ent.txBytes.Add(uint64(nr))
			}

			nw, ew := dst.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if ew != nil {
				return total, ew
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if er != nil {
			if errors.Is(er, io.EOF) {
				return total, nil
			}
			return total, er
		}
	}
}

func (m *Manager) GetClientStats() []ClientStat {
	cfg := m.cfgMgr.Get()
	defRule := cfg.DefaultIPRule
	ruleMap := make(map[string]config.IPRule, len(cfg.IPRules))
	for _, r := range cfg.IPRules {
		ruleMap[r.IP] = r
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	seen := make(map[string]bool)
	stats := make([]ClientStat, 0, len(m.entries)+len(ruleMap))

	for ip, ent := range m.entries {
		seen[ip] = true
		r := resolveRule(ip, ruleMap, defRule)
		stats = append(stats, ClientStat{
			IP:           ip,
			Name:         r.Name,
			Blocked:      ent.blocked,
			DownloadKBps: r.DownloadKBps,
			UploadKBps:   r.UploadKBps,
			ActiveConns:  len(ent.activeConns),
			RxBytes:      ent.rxBytes.Load(),
			TxBytes:      ent.txBytes.Load(),
		})
	}

	for ip, r := range ruleMap {
		if seen[ip] {
			continue
		}
		stats = append(stats, ClientStat{
			IP:           ip,
			Name:         r.Name,
			Blocked:      r.Blocked,
			DownloadKBps: r.DownloadKBps,
			UploadKBps:   r.UploadKBps,
		})
	}

	sort.Slice(stats, func(i, j int) bool {
		return stats[i].IP < stats[j].IP
	})

	return stats
}
