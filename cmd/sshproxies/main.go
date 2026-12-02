package main

import (
	"flag"
	"os"
	"os/signal"
	"syscall"

	"github.com/khotiburrahman/sshproxies/internal/config"
	"github.com/khotiburrahman/sshproxies/internal/dns"
	"github.com/khotiburrahman/sshproxies/internal/firewall"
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

	fwMgr := firewall.NewManager()
	tunnelMgr := sshclient.NewManager(cfgMgr, fwMgr)

	redirSrv := sshclient.NewRedirServer(cfgMgr, tunnelMgr)
	if err := redirSrv.Start(); err != nil {
		logger.Log("[FATAL] Gagal menjalankan Transparent Proxy listener: %v", err)
		os.Exit(1)
	}

	dnsSrv := dns.NewForwarder(cfgMgr, tunnelMgr)
	if err := dnsSrv.Start(); err != nil {
		logger.Log("[FATAL] Gagal menjalankan DNS Forwarder: %v", err)
		os.Exit(1)
	}

	webSrv := webui.NewServer(cfgMgr, tunnelMgr, redirSrv, dnsSrv)
	go func() {
		if err := webSrv.Start(); err != nil {
			logger.Log("[FATAL] Web UI berhenti: %v", err)
			os.Exit(1)
		}
	}()

	logger.Log("[SYSTEM] sshproxies siap. Web UI berjalan di port %d", cfgMgr.Get().WebPort)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	logger.Log("[SYSTEM] Menerima sinyal berhenti, membersihkan iptables dan koneksi...")
	tunnelMgr.Stop()
	redirSrv.Stop()
	dnsSrv.Stop()
}
