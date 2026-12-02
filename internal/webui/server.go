package webui

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"

	"github.com/khotiburrahman/sshproxies/internal/config"
	"github.com/khotiburrahman/sshproxies/internal/dns"
	"github.com/khotiburrahman/sshproxies/internal/firewall"
	"github.com/khotiburrahman/sshproxies/internal/limiter"
	"github.com/khotiburrahman/sshproxies/internal/logger"
	"github.com/khotiburrahman/sshproxies/internal/sshclient"
)

//go:embed static/*
var staticFS embed.FS

type Server struct {
	cfgMgr    *config.Manager
	tunnelMgr *sshclient.Manager
	redirSrv  *sshclient.RedirServer
	dnsSrv    *dns.Forwarder
	limMgr    *limiter.Manager
	fwMgr     *firewall.Manager
}

func NewServer(cfgMgr *config.Manager, tunnelMgr *sshclient.Manager, redirSrv *sshclient.RedirServer, dnsSrv *dns.Forwarder, limMgr *limiter.Manager, fwMgr *firewall.Manager) *Server {
	return &Server{
		cfgMgr:    cfgMgr,
		tunnelMgr: tunnelMgr,
		redirSrv:  redirSrv,
		dnsSrv:    dnsSrv,
		limMgr:    limMgr,
		fwMgr:     fwMgr,
	}
}

func (s *Server) Start() error {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/clients", s.handleClients)
	mux.HandleFunc("/api/geosite/status", s.handleGeositeStatus)
	mux.HandleFunc("/api/geosite/update", s.handleGeositeUpdate)
	mux.HandleFunc("/api/control", s.handleControl)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/logs", s.handleLogs)

	port := s.cfgMgr.Get().WebPort
	return http.ListenAndServe(fmt.Sprintf("0.0.0.0:%d", port), mux)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.tunnelMgr.GetStatus())
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.limMgr.GetClientStats())
}

func (s *Server) handleGeositeStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.dnsSrv.GeositeStatus())
}

func (s *Server) handleGeositeUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.dnsSrv.UpdateGeosite()
	s.dnsSrv.ClearCache()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "updating"})
}

func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	switch req.Action {
	case "start":
		s.tunnelMgr.Start()
	case "stop":
		s.tunnelMgr.Stop()
	case "restart":
		go s.tunnelMgr.Restart()
	default:
		http.Error(w, "Aksi tidak dikenal", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(s.cfgMgr.Get())
		return
	}

	if r.Method == http.MethodPost {
		oldCfg := s.cfgMgr.Get()
		var newCfg config.Config
		if err := json.NewDecoder(r.Body).Decode(&newCfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.cfgMgr.Save(newCfg); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// Terapkan limit/block IP di Go engine & iptables secara real-time
		s.limMgr.SyncRules()
		s.fwMgr.ApplyBlockedIPs(newCfg)
		s.dnsSrv.ClearCache()

		if oldCfg.GeositeEnabled != newCfg.GeositeEnabled ||
			oldCfg.GeositeCategory != newCfg.GeositeCategory ||
			oldCfg.GeositePath != newCfg.GeositePath {
			s.dnsSrv.ReloadGeosite()
		}

		if oldCfg.RedirPort != newCfg.RedirPort {
			s.redirSrv.Stop()
			_ = s.redirSrv.Start()
		}
		if oldCfg.DNSPort != newCfg.DNSPort {
			s.dnsSrv.Stop()
			_ = s.dnsSrv.Start()
		}

		logger.Log("[CONFIG] Pengaturan disimpan & aturan diterapkan real-time.")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "saved"})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	for _, line := range logger.History() {
		fmt.Fprintf(w, "data: %s\n\n", line)
	}
	flusher.Flush()

	ch, cancel := logger.Subscribe()
	defer cancel()

	for {
		select {
		case <-r.Context().Done():
			return
		case line := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", line)
			flusher.Flush()
		}
	}
}
