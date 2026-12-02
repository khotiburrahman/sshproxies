package sshclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/khotiburrahman/sshproxies/internal/config"
	"github.com/khotiburrahman/sshproxies/internal/firewall"
	"github.com/khotiburrahman/sshproxies/internal/injector"
	"github.com/khotiburrahman/sshproxies/internal/logger"
)

type Status struct {
	State         string `json:"state"`
	ProfileName   string `json:"profile_name"`
	ServerIP      string `json:"server_ip"`
	ProxyIP       string `json:"proxy_ip"`
	UptimeSeconds int64  `json:"uptime_seconds"`
	RxBytes       uint64 `json:"rx_bytes"`
	TxBytes       uint64 `json:"tx_bytes"`
}

type Manager struct {
	cfgMgr *config.Manager
	fwMgr  *firewall.Manager

	OnDisconnect func()

	mu          sync.RWMutex
	client      *ssh.Client
	rawConn     net.Conn
	state       string
	profileName string
	serverIP    string
	proxyIP     string
	connectedAt time.Time
	cancelLoop  context.CancelFunc

	RxBytes atomic.Uint64
	TxBytes atomic.Uint64
}

func NewManager(cfgMgr *config.Manager, fwMgr *firewall.Manager) *Manager {
	return &Manager{
		cfgMgr: cfgMgr,
		fwMgr:  fwMgr,
		state:  "Disconnected",
	}
}

func (m *Manager) Start() {
	m.mu.Lock()
	if m.cancelLoop != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancelLoop = cancel
	m.mu.Unlock()

	go m.connectionLoop(ctx)
}

func (m *Manager) Stop() {
	m.mu.Lock()
	cancel := m.cancelLoop
	m.cancelLoop = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	m.closeSession()
	m.fwMgr.Clear(m.cfgMgr.Get())

	m.mu.Lock()
	m.state = "Disconnected"
	m.serverIP = ""
	m.proxyIP = ""
	m.mu.Unlock()

	logger.Log("[SSH] Layanan dihentikan dan aturan iptables dibersihkan.")
}

func (m *Manager) Restart() {
	m.Stop()
	time.Sleep(500 * time.Millisecond)
	m.Start()
}

func (m *Manager) closeSession() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil {
		_ = m.client.Close()
		m.client = nil
	}
	if m.rawConn != nil {
		_ = m.rawConn.Close()
		m.rawConn = nil
	}
}

func (m *Manager) connectionLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		cfg := m.cfgMgr.Get()
		prof, err := m.cfgMgr.GetActiveProfile()
		if err != nil {
			logger.Log("[SSH] Error profil: %v", err)
			return
		}

		m.mu.Lock()
		m.state = "Connecting"
		m.profileName = prof.Name
		m.mu.Unlock()

		logger.Log("[SSH] Memulai koneksi dengan profil '%s'...", prof.Name)

		dialRes, err := injector.DialSSHWithPayload(ctx, prof, 12*time.Second)
		if err != nil {
			logger.Log("%v", err)
			if !cfg.AutoReconnect {
				m.Stop()
				return
			}
			m.sleepWithContext(ctx, time.Duration(cfg.ReconnectDelay)*time.Second)
			continue
		}

		sshCfg := &ssh.ClientConfig{
			User:            prof.SSHUser,
			Auth:            []ssh.AuthMethod{ssh.Password(prof.SSHPass)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         12 * time.Second,
		}

		targetAddr := net.JoinHostPort(prof.SSHHost, fmt.Sprintf("%d", prof.SSHPort))
		sshConn, chans, reqs, err := ssh.NewClientConn(dialRes.Conn, targetAddr, sshCfg)
		if err != nil {
			_ = dialRes.Conn.Close()
			logger.Log("%s", classifySSHError(err))
			if !cfg.AutoReconnect {
				m.Stop()
				return
			}
			m.sleepWithContext(ctx, time.Duration(cfg.ReconnectDelay)*time.Second)
			continue
		}

		client := ssh.NewClient(sshConn, chans, reqs)
		initialIPs := getLocalIPv4Snapshot()

		m.mu.Lock()
		m.client = client
		m.rawConn = dialRes.Conn
		m.state = "Connected"
		m.serverIP = dialRes.ServerIP
		m.proxyIP = dialRes.ProxyIP
		m.connectedAt = time.Now()
		m.mu.Unlock()

		logger.Log("[SSH] Berhasil terhubung & terautentikasi ke %s (Server IP: %s)", targetAddr, dialRes.ServerIP)
		m.fwMgr.Apply(cfg, dialRes.ServerIP, dialRes.ProxyIP)

		err = m.monitorSession(ctx, client, time.Duration(cfg.KeepaliveSec)*time.Second, initialIPs)
		m.closeSession()
		m.fwMgr.Clear(cfg)
		if m.OnDisconnect != nil {
			m.OnDisconnect()
		}

		if ctx.Err() != nil {
			return
		}

		logger.Log("[SSH] Koneksi terputus: %v", err)
		m.mu.Lock()
		m.state = "Disconnected"
		m.serverIP = ""
		m.proxyIP = ""
		m.mu.Unlock()

		if !cfg.AutoReconnect {
			return
		}

		logger.Log("[SSH] Menyambung ulang dalam %d detik...", cfg.ReconnectDelay)
		m.sleepWithContext(ctx, time.Duration(cfg.ReconnectDelay)*time.Second)
	}
}

func classifySSHError(err error) string {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "unable to authenticate"),
		strings.Contains(msg, "no supported methods remain"):
		return fmt.Sprintf("[SSH][AUTH FAILED] Autentikasi SSH ditolak server — periksa username atau password akun SSH! (%v)", err)
	case strings.Contains(msg, "handshake failed"):
		return fmt.Sprintf("[SSH][HANDSHAKE] Negosiasi SSH gagal — pastikan port SSH benar dan payload cocok (%v)", err)
	case strings.Contains(msg, "i/o timeout"),
		strings.Contains(msg, "timed out"):
		return "[MODEM/WAN] Timeout saat login SSH — koneksi modem melambat atau terputus"
	case strings.Contains(msg, "connection reset"),
		strings.Contains(msg, "eof"):
		return "[SSH/PROXY] Koneksi diputus paksa (reset/EOF) saat negosiasi SSH"
	default:
		return fmt.Sprintf("[SSH][ERROR] Gagal membuat sesi SSH: %v", err)
	}
}

func (m *Manager) monitorSession(ctx context.Context, client *ssh.Client, interval time.Duration, initialIPs string) error {
	done := make(chan error, 1)
	go func() {
		done <- client.Wait()
	}()

	kaTicker := time.NewTicker(interval)
	defer kaTicker.Stop()

	ipTicker := time.NewTicker(2 * time.Second)
	defer ipTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			if err == nil {
				return errors.New("[TUNNEL] Server SSH menutup sesi secara normal (EOF)")
			}
			return fmt.Errorf("[TUNNEL] Sesi SSH terputus: %v", err)
		case <-ipTicker.C:
			currIPs := getLocalIPv4Snapshot()
			if currIPs == "" {
				return errors.New("[MODEM/WAN] Koneksi modem hilang (tidak ada interface IP aktif)")
			}
			if initialIPs != "" && currIPs != initialIPs {
				return fmt.Errorf("[MODEM/WAN] IP jaringan berubah (%s -> %s)", initialIPs, currIPs)
			}
		case <-kaTicker.C:
			if err := sendKeepaliveWithTimeout(ctx, client, 5*time.Second); err != nil {
				return err
			}
		}
	}
}

func sendKeepaliveWithTimeout(ctx context.Context, client *ssh.Client, timeout time.Duration) error {
	errCh := make(chan error, 1)
	go func() {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		errCh <- err
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("[MODEM/WAN] Keepalive gagal (jalur internet/modem putus): %v", err)
		}
		return nil
	case <-timer.C:
		return errors.New("[MODEM/WAN] Keepalive timeout 5 detik (modem bengong atau koneksi hilang)")
	}
}

func getLocalIPv4Snapshot() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	var ips []string
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				ips = append(ips, ip4.String())
			}
		}
	}
	sort.Strings(ips)
	return strings.Join(ips, ",")
}

func (m *Manager) Dial(network, addr string) (net.Conn, error) {
	m.mu.RLock()
	client := m.client
	m.mu.RUnlock()

	if client == nil {
		return nil, errors.New("tunnel SSH belum terhubung")
	}
	return client.Dial(network, addr)
}

func (m *Manager) GetStatus() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var uptime int64
	if m.state == "Connected" && !m.connectedAt.IsZero() {
		uptime = int64(time.Since(m.connectedAt).Seconds())
	}

	return Status{
		State:         m.state,
		ProfileName:   m.profileName,
		ServerIP:      m.serverIP,
		ProxyIP:       m.proxyIP,
		UptimeSeconds: uptime,
		RxBytes:       m.RxBytes.Load(),
		TxBytes:       m.TxBytes.Load(),
	}
}

func (m *Manager) sleepWithContext(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
