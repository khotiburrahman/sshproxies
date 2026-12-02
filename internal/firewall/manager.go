package firewall

import (
	"os/exec"
	"strconv"
	"strings"

	"github.com/khotiburrahman/sshproxies/internal/config"
	"github.com/khotiburrahman/sshproxies/internal/logger"
)

type Manager struct{}

func NewManager() *Manager {
	return &Manager{}
}

func (m *Manager) Apply(cfg config.Config, sshIP, proxyIP string) {
	if cfg.IptablesScript == "" {
		return
	}

	bypass := strings.Join(cfg.BypassIPs, ",")
	args := []string{
		cfg.IptablesScript,
		"start",
		strconv.Itoa(cfg.RedirPort),
		strconv.Itoa(cfg.DNSPort),
		cfg.LanInterface,
		sshIP,
		proxyIP,
		bypass,
	}

	out, err := exec.Command("/bin/sh", args...).CombinedOutput()
	if err != nil {
		logger.Log("[IPTABLES] Gagal menerapkan aturan: %v | %s", err, strings.TrimSpace(string(out)))
		return
	}
	logger.Log("[IPTABLES] Transparent proxy aktif (Redir:%d, DNS:%d, Bypass:%s)", cfg.RedirPort, cfg.DNSPort, bypass)
}

func (m *Manager) Clear(cfg config.Config) {
	if cfg.IptablesScript == "" {
		return
	}
	out, err := exec.Command("/bin/sh", cfg.IptablesScript, "stop").CombinedOutput()
	if err != nil {
		logger.Log("[IPTABLES] Peringatan saat stop: %v | %s", err, strings.TrimSpace(string(out)))
		return
	}
	logger.Log("[IPTABLES] Aturan transparent proxy dibersihkan.")
}
