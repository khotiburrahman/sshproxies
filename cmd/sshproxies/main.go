package main

import (
	"flag"
	"os"
	"os/signal"
	"syscall"

	"github.com/khotiburrahman/sshproxies/internal/config"
	"github.com/khotiburrahman/sshproxies/internal/dns"
	"github.com/khotiburrahman/sshproxies/internal/firewall"
	"github.com/khotiburrahman/sshproxies/internal/limiter"
	"github.com/khotiburrahman/sshproxies/internal/logger"
	"github.com/khotiburrahman/sshproxies/internal/sshclient"
	"github.com/khotiburrahman/sshproxies/internal/webui"
)

func main() {
	configPath := flag.String("config", "/etc/sshproxies/config.json", "Path ke file config.json")
	flag.Parse()

	cfgMgr, err := config.NewManager(*configPath)
	if err != nil {
		logger.Log("[FATAL] Gagal memuat konfigurasi: %v", err)
		os.Exit(1)
	}

	cfg := cfgMgr.Get()
	limMgr := limiter.NewManager(cfgMgr)
	fwMgr := firewall.NewManager()
	tunnelMgr := sshclient.NewManager(cfgMgr, fwMgr)

	// Terapkan daftar blokir IP sejak awal layanan berjalan
	fwMgr.ApplyBlockedIPs(cfg)

	redirSrv := sshclient.NewRedirServer(cfgMgr, tunnelMgr, limMgr)
	if err := redirSrv.Start(); err != nil {
		logger.Log("[ERROR] Transparent Proxy listener gagal start (ganti port di UI): %v", err)
	}

	dnsSrv := dns.NewForwarder(cfgMgr, tunnelMgr, limMgr)
	if err := dnsSrv.Start(); err != nil {
		logger.Log("[ERROR] DNS Forwarder gagal start (ganti port di UI): %v", err)
	}

	tunnelMgr.OnDisconnect = func() {
		dnsSrv.ResetConnections()
	}

	webSrv := webui.NewServer(cfgMgr, tunnelMgr, redirSrv, dnsSrv, limMgr, fwMgr)
	go func() {
		if err := webSrv.Start(); err != nil {
			logger.Log("[FATAL] Web UI berhenti: %v", err)
			os.Exit(1)
		}
	}()

	logger.Log("[SYSTEM] sshproxies siap. Web UI berjalan di port %d", cfg.WebPort)

	if cfg.IsAutoStart() {
		logger.Log("[SYSTEM] Auto-start aktif, memulai koneksi SSH...")
		tunnelMgr.Start()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	logger.Log("[SYSTEM] Menerima sinyal berhenti, membersihkan iptables dan koneksi...")
	tunnelMgr.Stop()
	redirSrv.Stop()
	dnsSrv.Stop()
}
