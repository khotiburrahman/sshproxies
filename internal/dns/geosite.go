package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/khotiburrahman/sshproxies/internal/config"
	"github.com/khotiburrahman/sshproxies/internal/logger"
	"github.com/khotiburrahman/sshproxies/internal/netutil"
	"github.com/khotiburrahman/sshproxies/internal/sshclient"
)

type GeositeInfo struct {
	Enabled        bool     `json:"enabled"`
	Loaded         bool     `json:"loaded"`
	Updating       bool     `json:"updating"`
	RuleCount      int      `json:"rule_count"`
	Categories     []string `json:"categories"`
	ActiveCategory string   `json:"active_category"`
	LastUpdated    string   `json:"last_updated"`
	FileSizeKB     int64    `json:"file_size_kb"`
	LastError      string   `json:"last_error"`
}

type GeositeManager struct {
	cfgMgr    *config.Manager
	tunnelMgr *sshclient.Manager

	dlMu     sync.Mutex
	updating bool

	mu             sync.RWMutex
	fullDomains    map[string]struct{}
	rootDomains    map[string]struct{}
	plainKeywords  []string
	regexRules     []*regexp.Regexp
	categories     []string
	activeCategory string
	lastUpdated    string
	fileSizeKB     int64
	lastError      string
}

func NewGeositeManager(cfgMgr *config.Manager, tunnelMgr *sshclient.Manager) *GeositeManager {
	g := &GeositeManager{
		cfgMgr:      cfgMgr,
		tunnelMgr:   tunnelMgr,
		fullDomains: make(map[string]struct{}),
		rootDomains: make(map[string]struct{}),
	}

	cfg := cfgMgr.Get()
	if cfg.GeositeEnabled {
		if err := g.LoadFromDisk(); err != nil {
			logger.Log("[GEOSITE] File lokal belum tersedia (%v), mengunduh dari URL...", err)
			go g.UpdateFromURL()
		}
	}

	go g.autoUpdateLoop()
	return g
}

func (g *GeositeManager) autoUpdateLoop() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for range ticker.C {
		cfg := g.cfgMgr.Get()
		if !cfg.GeositeEnabled || cfg.GeositeUpdateHours <= 0 || cfg.GeositeURL == "" {
			continue
		}
		info, err := os.Stat(cfg.GeositePath)
		if err != nil || time.Since(info.ModTime()) >= time.Duration(cfg.GeositeUpdateHours)*time.Hour {
			g.UpdateFromURL()
		}
	}
}

func (g *GeositeManager) LoadFromDisk() error {
	cfg := g.cfgMgr.Get()
	if !cfg.GeositeEnabled {
		g.Clear()
		return nil
	}

	path := cfg.GeositePath
	if path == "" {
		path = "/etc/sshproxies/geosite.dat"
	}

	stat, err := os.Stat(path)
	if err != nil {
		return err
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	full, root, plain, regexes, cats, err := parseGeoSiteProtobuf(raw, cfg.GeositeCategory)
	if err != nil {
		g.mu.Lock()
		g.lastError = err.Error()
		g.mu.Unlock()
		return err
	}

	total := len(full) + len(root) + len(plain) + len(regexes)
	g.mu.Lock()
	g.fullDomains = full
	g.rootDomains = root
	g.plainKeywords = plain
	g.regexRules = regexes
	g.categories = cats
	g.activeCategory = cfg.GeositeCategory
	g.lastUpdated = stat.ModTime().Format("2006-01-02 15:04:05")
	g.fileSizeKB = stat.Size() / 1024
	g.lastError = ""
	g.mu.Unlock()

	raw = nil
	runtime.GC()

	logger.Log("[GEOSITE] Berhasil memuat %d domain blokir iklan (Kategori tersedia: %s)", total, strings.Join(cats, ", "))
	if total == 0 && len(cats) > 0 {
		logger.Log("[GEOSITE] Peringatan: Kategori '%s' kosong/tidak ditemukan. Gunakan salah satu: %s atau kosongkan untuk memuat semua.", cfg.GeositeCategory, strings.Join(cats, ", "))
	}
	return nil
}

func (g *GeositeManager) Clear() {
	g.mu.Lock()
	g.fullDomains = make(map[string]struct{})
	g.rootDomains = make(map[string]struct{})
	g.plainKeywords = nil
	g.regexRules = nil
	g.mu.Unlock()
	runtime.GC()
}

func (g *GeositeManager) UpdateFromURL() {
	g.dlMu.Lock()
	if g.updating {
		g.dlMu.Unlock()
		return
	}
	g.updating = true
	g.dlMu.Unlock()

	defer func() {
		g.dlMu.Lock()
		g.updating = false
		g.dlMu.Unlock()
	}()

	cfg := g.cfgMgr.Get()
	if strings.TrimSpace(cfg.GeositeURL) == "" {
		g.setError("URL geosite.dat kosong")
		return
	}

	path := cfg.GeositePath
	if path == "" {
		path = "/etc/sshproxies/geosite.dat"
	}

	logger.Log("[GEOSITE] Mengunduh geosite.dat dari %s ...", cfg.GeositeURL)

	directDialer := &net.Dialer{
		Timeout: 15 * time.Second,
		Control: netutil.SetSocketMark,
	}
	client := &http.Client{
		Timeout: 45 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if conn, err := g.tunnelMgr.Dial(network, addr); err == nil {
					return conn, nil
				}
				return directDialer.DialContext(ctx, network, addr)
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.DoHInsecure},
		},
	}

	resp, err := client.Get(cfg.GeositeURL)
	if err != nil {
		msg := fmt.Sprintf("Gagal mengunduh geosite.dat: %v", err)
		logger.Log("[GEOSITE] %s", msg)
		g.setError(msg)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("Gagal mengunduh geosite.dat: HTTP %d", resp.StatusCode)
		logger.Log("[GEOSITE] %s", msg)
		g.setError(msg)
		return
	}

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		g.setError(err.Error())
		return
	}

	tmpPath := path + ".tmp"
	f, err := os.Create(tmpPath)
	if err != nil {
		g.setError(err.Error())
		return
	}

	_, copyErr := io.Copy(f, io.LimitReader(resp.Body, 32*1024*1024))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		msg := fmt.Sprintf("Gagal menyimpan geosite.dat: %v", copyErr)
		logger.Log("[GEOSITE] %s", msg)
		g.setError(msg)
		return
	}

	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		g.setError(err.Error())
		return
	}

	if err := g.LoadFromDisk(); err != nil {
		logger.Log("[GEOSITE] File terunduh namun gagal diparsing: %v", err)
	}
}

func (g *GeositeManager) setError(msg string) {
	g.mu.Lock()
	g.lastError = msg
	g.mu.Unlock()
}

func (g *GeositeManager) Match(domain string) bool {
	if !g.cfgMgr.Get().GeositeEnabled {
		return false
	}

	g.mu.RLock()
	defer g.mu.RUnlock()

	if len(g.fullDomains) == 0 && len(g.rootDomains) == 0 && len(g.plainKeywords) == 0 && len(g.regexRules) == 0 {
		return false
	}

	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return false
	}

	// 1. Cek Full Domain
	if _, ok := g.fullDomains[d]; ok {
		return true
	}

	// 2. Cek Root Domain & seluruh subdomain-nya
	sub := d
	for {
		if _, ok := g.rootDomains[sub]; ok {
			return true
		}
		idx := strings.IndexByte(sub, '.')
		if idx == -1 {
			break
		}
		sub = sub[idx+1:]
	}

	// 3. Cek Keyword (Plain)
	for _, kw := range g.plainKeywords {
		if strings.Contains(d, kw) {
			return true
		}
	}

	// 4. Cek Regex
	for _, re := range g.regexRules {
		if re.MatchString(d) {
			return true
		}
	}

	return false
}

func (g *GeositeManager) GetStatus() GeositeInfo {
	g.dlMu.Lock()
	upd := g.updating
	g.dlMu.Unlock()

	g.mu.RLock()
	defer g.mu.RUnlock()

	total := len(g.fullDomains) + len(g.rootDomains) + len(g.plainKeywords) + len(g.regexRules)
	return GeositeInfo{
		Enabled:        g.cfgMgr.Get().GeositeEnabled,
		Loaded:         total > 0,
		Updating:       upd,
		RuleCount:      total,
		Categories:     append([]string(nil), g.categories...),
		ActiveCategory: g.activeCategory,
		LastUpdated:    g.lastUpdated,
		FileSizeKB:     g.fileSizeKB,
		LastError:      g.lastError,
	}
}

// --- PURE GO PROTOBUF WIRE PARSER UNTUK V2FLY GEOSITE.DAT ---

func parseGeoSiteProtobuf(data []byte, categoryFilter string) (
	full map[string]struct{},
	root map[string]struct{},
	plain []string,
	regexes []*regexp.Regexp,
	categories []string,
	err error,
) {
	full = make(map[string]struct{})
	root = make(map[string]struct{})

	wanted := make(map[string]bool)
	for _, c := range strings.Split(categoryFilter, ",") {
		c = strings.ToLower(strings.TrimSpace(c))
		if c != "" && c != "*" && c != "all" {
			wanted[c] = true
		}
	}
	loadAll := len(wanted) == 0

	pos := 0
	for pos < len(data) {
		tag, n := binary.Uvarint(data[pos:])
		if n <= 0 {
			return nil, nil, nil, nil, nil, errors.New("format varint geosite.dat rusak")
		}
		pos += n

		fieldNum := tag >> 3
		wireType := tag & 0x07

		if fieldNum == 1 && wireType == 2 {
			length, n := binary.Uvarint(data[pos:])
			if n <= 0 || pos+n+int(length) > len(data) {
				return nil, nil, nil, nil, nil, errors.New("panjang entry geosite tidak valid")
			}
			pos += n
			entryBytes := data[pos : pos+int(length)]
			pos += int(length)

			code, rawDomains, err := parseGeoSiteEntry(entryBytes)
			if err != nil {
				return nil, nil, nil, nil, nil, err
			}
			if code != "" {
				categories = append(categories, code)
			}

			if loadAll || wanted[strings.ToLower(code)] {
				for _, domBytes := range rawDomains {
					dType, dVal, err := parseDomainEntry(domBytes)
					if err != nil || dVal == "" {
						continue
					}
					switch dType {
					case 0: // Plain (keyword)
						plain = append(plain, dVal)
					case 1: // Regex
						if re, err := regexp.Compile(dVal); err == nil {
							regexes = append(regexes, re)
						}
					case 2: // RootDomain (domain + subdomain)
						root[dVal] = struct{}{}
					case 3: // Full (exact)
						full[dVal] = struct{}{}
					}
				}
			}
		} else {
			nextPos, err := skipProtoField(data, pos, wireType)
			if err != nil {
				return nil, nil, nil, nil, nil, err
			}
			pos = nextPos
		}
	}

	sort.Strings(categories)
	return full, root, plain, regexes, categories, nil
}

func parseGeoSiteEntry(entry []byte) (string, [][]byte, error) {
	var code string
	var domains [][]byte
	pos := 0

	for pos < len(entry) {
		tag, n := binary.Uvarint(entry[pos:])
		if n <= 0 {
			return "", nil, errors.New("varint entry rusak")
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x07

		switch {
		case fieldNum == 1 && wireType == 2:
			l, n := binary.Uvarint(entry[pos:])
			if n <= 0 || pos+n+int(l) > len(entry) {
				return "", nil, errors.New("country_code tidak valid")
			}
			pos += n
			code = string(entry[pos : pos+int(l)])
			pos += int(l)
		case fieldNum == 2 && wireType == 2:
			l, n := binary.Uvarint(entry[pos:])
			if n <= 0 || pos+n+int(l) > len(entry) {
				return "", nil, errors.New("domain entry tidak valid")
			}
			pos += n
			domains = append(domains, entry[pos:pos+int(l)])
			pos += int(l)
		default:
			nextPos, err := skipProtoField(entry, pos, wireType)
			if err != nil {
				return "", nil, err
			}
			pos = nextPos
		}
	}
	return code, domains, nil
}

func parseDomainEntry(dom []byte) (int, string, error) {
	domType := 0
	var domVal string
	pos := 0

	for pos < len(dom) {
		tag, n := binary.Uvarint(dom[pos:])
		if n <= 0 {
			return 0, "", errors.New("varint domain rusak")
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x07

		switch {
		case fieldNum == 1 && wireType == 0:
			v, n := binary.Uvarint(dom[pos:])
			if n <= 0 {
				return 0, "", errors.New("tipe domain tidak valid")
			}
			pos += n
			domType = int(v)
		case fieldNum == 2 && wireType == 2:
			l, n := binary.Uvarint(dom[pos:])
			if n <= 0 || pos+n+int(l) > len(dom) {
				return 0, "", errors.New("nilai domain tidak valid")
			}
			pos += n
			domVal = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(string(dom[pos:pos+int(l)]))), ".")
			pos += int(l)
		default:
			nextPos, err := skipProtoField(dom, pos, wireType)
			if err != nil {
				return 0, "", err
			}
			pos = nextPos
		}
	}
	return domType, domVal, nil
}

func skipProtoField(data []byte, pos int, wireType uint64) (int, error) {
	switch wireType {
	case 0: // Varint
		_, n := binary.Uvarint(data[pos:])
		if n <= 0 {
			return 0, errors.New("skip varint gagal")
		}
		return pos + n, nil
	case 1: // 64-bit
		if pos+8 > len(data) {
			return 0, errors.New("skip 64-bit gagal")
		}
		return pos + 8, nil
	case 2: // Length-delimited
		l, n := binary.Uvarint(data[pos:])
		if n <= 0 || pos+n+int(l) > len(data) {
			return 0, errors.New("skip bytes gagal")
		}
		return pos + n + int(l), nil
	case 5: // 32-bit
		if pos+4 > len(data) {
			return 0, errors.New("skip 32-bit gagal")
		}
		return pos + 4, nil
	default:
		return 0, fmt.Errorf("wireType tidak dikenal: %d", wireType)
	}
}
