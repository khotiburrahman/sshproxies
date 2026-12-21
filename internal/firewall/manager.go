package firewall

import (
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"github.com/khotiburrahman/sshproxies/internal/config"
	"github.com/khotiburrahman/sshproxies/internal/logger"
)

type Manager struct {
	mu          sync.Mutex
	active      bool
	lastSSHIP   string
	lastProxyIP string
}

func NewManager() *Manager {
	return &Manager{}
}

func blockedList(cfg config.Config) string {
	var blocked []string
	for _, r := range cfg.IPRules {
		ip := strings.TrimSpace(r.IP)
		if r.Blocked && ip != "" {
			blocked = append(blocked, ip)
		}
	}
	return strings.Join(blocked, ",")
}

func flushConntrackForBlocked(cfg config.Config) {
	if _, err := exec.LookPath("conntrack"); err != nil {
		return
	}
	for _, r := range cfg.IPRules {
		ip := strings.TrimSpace(r.IP)
		if r.Blocked && ip != "" {
			_ = exec.Command("conntrack", "-D", "-s", ip).Run()
			_ = exec.Command("conntrack", "-D", "-d", ip).Run()
		}
	}
}

func (m *Manager) Apply(cfg config.Config, sshIP, proxyIP string) {
	if cfg.IptablesScript == "" {
		return
	}

	m.mu.Lock()
	m.active = true
	m.lastSSHIP = sshIP
	m.lastProxyIP = proxyIP
	m.mu.Unlock()

	bypass := strings.Join(cfg.BypassIPs, ",")
	blocked := blockedList(cfg)

	args := []string{
		cfg.IptablesScript,
		"start",
		strconv.Itoa(cfg.RedirPort),
		strconv.Itoa(cfg.DNSPort),
		cfg.LanInterface,
		sshIP,
		proxyIP,
		bypass,
		blocked,
	}

	out, err := exec.Command("/bin/sh", args...).CombinedOutput()
	if err != nil {
		logger.Log("[IPTABLES] Gagal menerapkan aturan: %v | %s", err, strings.TrimSpace(string(out)))
		return
	}
	flushConntrackForBlocked(cfg)
	logger.Log("[IPTABLES] Transparent proxy aktif (Redir:%d, DNS:%d, Bypass:%s, Block:%s)", cfg.RedirPort, cfg.DNSPort, bypass, blocked)
}

// ApplyBlockedIPs memperbarui daftar blokir IP di iptables secara real-time tanpa memutus koneksi klien lain
func (m *Manager) ApplyBlockedIPs(cfg config.Config) {
	if cfg.IptablesScript == "" {
		return
	}

	blocked := blockedList(cfg)
	args := []string{
		cfg.IptablesScript,
		"block",
		strconv.Itoa(cfg.RedirPort),
		strconv.Itoa(cfg.DNSPort),
		cfg.LanInterface,
		"",
		"",
		"",
		blocked,
	}

	out, err := exec.Command("/bin/sh", args...).CombinedOutput()
	if err != nil {
		logger.Log("[IPTABLES] Gagal memperbarui block IP: %v | %s", err, strings.TrimSpace(string(out)))
		return
	}
	flushConntrackForBlocked(cfg)
	if blocked != "" {
		logger.Log("[IPTABLES] Daftar block IP diperbarui: %s", blocked)
	}
}

func (m *Manager) Clear(cfg config.Config) {
	m.mu.Lock()
	m.active = false
	m.mu.Unlock()

	if cfg.IptablesScript == "" {
		return
	}
	out, err := exec.Command("/bin/sh", cfg.IptablesScript, "stop", strconv.Itoa(cfg.RedirPort), strconv.Itoa(cfg.DNSPort), cfg.LanInterface).CombinedOutput()
	if err != nil {
		logger.Log("[IPTABLES] Peringatan saat stop: %v | %s", err, strings.TrimSpace(string(out)))
		return
	}
	logger.Log("[IPTABLES] Aturan transparent proxy & block IP dibersihkan.")
}
