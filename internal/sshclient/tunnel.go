package sshclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/username/sshproxies/internal/config"
	"github.com/username/sshproxies/internal/firewall"
	"github.com/username/sshproxies/internal/injector"
	"github.com/username/sshproxies/internal/logger"
)

type Status struct {
	State         string `json:"state"` // "Disconnected", "Connecting", "Connected"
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
			logger.Log("[SSH] Gagal dial: %v", err)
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
			logger.Log("[SSH] Handshake / autentikasi gagal: %v", err)
			if !cfg.AutoReconnect {
				m.Stop()
				return
			}
			m.sleepWithContext(ctx, time.Duration(cfg.ReconnectDelay)*time.Second)
			continue
		}

		client := ssh.NewClient(sshConn, chans, reqs)

		m.mu.Lock()
		m.client = client
		m.rawConn = dialRes.Conn
		m.state = "Connected"
		m.serverIP = dialRes.ServerIP
		m.proxyIP = dialRes.ProxyIP
		m.connectedAt = time.Now()
		m.mu.Unlock()

		logger.Log("[SSH] Terhubung ke %s (Server IP: %s)", targetAddr, dialRes.ServerIP)
		m.fwMgr.Apply(cfg, dialRes.ServerIP, dialRes.ProxyIP)

		// Jalankan keepalive hingga sesi terputus atau dibatalkan
		err = m.monitorSession(ctx, client, time.Duration(cfg.KeepaliveSec)*time.Second)
		m.closeSession()

		if ctx.Err() != nil {
			return
		}

		logger.Log("[SSH] Koneksi terputus: %v", err)
		m.mu.Lock()
		m.state = "Disconnected"
		m.mu.Unlock()

		if !cfg.AutoReconnect {
			m.fwMgr.Clear(cfg)
			return
		}

		logger.Log("[SSH] Menyambung ulang dalam %d detik...", cfg.ReconnectDelay)
		m.sleepWithContext(ctx, time.Duration(cfg.ReconnectDelay)*time.Second)
	}
}

func (m *Manager) monitorSession(ctx context.Context, client *ssh.Client, interval time.Duration) error {
	done := make(chan error, 1)
	go func() {
		done <- client.Wait()
	}()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			return err
		case <-ticker.C:
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			if err != nil {
				return fmt.Errorf("keepalive timeout: %w", err)
			}
		}
	}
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
