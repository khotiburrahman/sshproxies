package config

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
)

type Profile struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Mode          string `json:"mode"` // "ssh_http", "ssh_direct", "vless_ws", "vless_tls", "trojan_ws", "trojan_tls"
	SSHHost       string `json:"ssh_host"`
	SSHPort       int    `json:"ssh_port"`
	SSHUser       string `json:"ssh_user"`
	SSHPass       string `json:"ssh_pass"`
	UUID          string `json:"uuid"`
	WSHost        string `json:"ws_host"`
	WSPath        string `json:"ws_path"`
	TLS           bool   `json:"tls"`
	SNI           string `json:"sni"`
	AllowInsecure bool   `json:"allow_insecure"`
	ProxyHost     string `json:"proxy_host"`
	ProxyPort     int    `json:"proxy_port"`
	Payload       string `json:"payload"`
	TCPNoDelay    bool   `json:"tcp_nodelay"`
}

type IPRule struct {
	IP           string `json:"ip"`
	Name         string `json:"name"`
	Blocked      bool   `json:"blocked"`
	DownloadKBps int    `json:"download_kbps"` // 0 = unlimited
	UploadKBps   int    `json:"upload_kbps"`   // 0 = unlimited
}

type DefaultIPRule struct {
	Blocked      bool `json:"blocked"`
	DownloadKBps int  `json:"download_kbps"` // 0 = unlimited
	UploadKBps   int  `json:"upload_kbps"`   // 0 = unlimited
}

type Config struct {
	WebPort            int           `json:"web_port"`
	RedirPort          int           `json:"redir_port"`
	DNSPort            int           `json:"dns_port"`
	PrimaryDNS         string        `json:"primary_dns"`
	SecondaryDNS       string        `json:"secondary_dns"`
	DNSCache           bool          `json:"dns_cache"`
	DoHInsecure        bool          `json:"doh_insecure"`
	GeositeEnabled     bool          `json:"geosite_enabled"`
	GeositeURL         string        `json:"geosite_url"`
	GeositePath        string        `json:"geosite_path"`
	GeositeCategory    string        `json:"geosite_category"`
	GeositeUpdateHours int           `json:"geosite_update_hours"`
	DomainWhitelist    []string      `json:"domain_whitelist"`
	DomainBlacklist    []string      `json:"domain_blacklist"`
	IPRules            []IPRule      `json:"ip_rules"`
	DefaultIPRule      DefaultIPRule `json:"default_ip_rule"`
	LanInterface       string        `json:"lan_interface"`
	BypassIPs          []string      `json:"bypass_ips"`
	IptablesScript     string        `json:"iptables_script"`
	AutoStart          *bool         `json:"auto_start,omitempty"`
	AutoReconnect      bool          `json:"auto_reconnect"`
	ReconnectDelay     int           `json:"reconnect_delay"`
	KeepaliveSec       int           `json:"keepalive_sec"`
	ActiveProfile      string        `json:"active_profile"`
	Profiles           []Profile     `json:"profiles"`
}

func (c Config) IsAutoStart() bool {
	if c.AutoStart == nil {
		return true
	}
	return *c.AutoStart
}

type Manager struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

func NewManager(path string) (*Manager, error) {
	m := &Manager{path: path}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		m.cfg = defaultConfig()
		if err := m.Save(m.cfg); err != nil {
			return nil, err
		}
		return m, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &m.cfg); err != nil {
		return nil, err
	}
	if m.cfg.GeositePath == "" {
		m.cfg.GeositePath = "/etc/sshproxies/geosite.dat"
	}
	if m.cfg.GeositeURL == "" {
		m.cfg.GeositeURL = "https://raw.githubusercontent.com/khotiburrahman/oisd_big_clash/refs/heads/main/geosite.dat"
	}
	if m.cfg.AutoStart == nil {
		t := true
		m.cfg.AutoStart = &t
	}
	return m, nil
}

func defaultConfig() Config {
	autoStart := true
	return Config{
		WebPort:            8080,
		RedirPort:          1081,
		DNSPort:            5354,
		PrimaryDNS:         "https://dns.adguard-dns.com/dns-query",
		SecondaryDNS:       "https://94.140.15.15/dns-query",
		DNSCache:           true,
		DoHInsecure:        false,
		GeositeEnabled:     true,
		GeositeURL:         "https://raw.githubusercontent.com/khotiburrahman/oisd_big_clash/refs/heads/main/geosite.dat",
		GeositePath:        "/etc/sshproxies/geosite.dat",
		GeositeCategory:    "",
		GeositeUpdateHours: 24,
		DomainWhitelist:    []string{},
		DomainBlacklist:    []string{"doubleclick.net", "googlesyndication.com"},
		IPRules:            []IPRule{},
		DefaultIPRule:      DefaultIPRule{},
		LanInterface:       "br-lan",
		BypassIPs:          []string{},
		IptablesScript:     "/etc/sshproxies/iptables.sh",
		AutoStart:          &autoStart,
		AutoReconnect:      true,
		ReconnectDelay:     3,
		KeepaliveSec:       5,
		ActiveProfile:      "default-1",
		Profiles: []Profile{
			{
				ID:            "default-1",
				Name:          "Profil Default",
				Mode:          "ssh_http",
				SSHHost:       "vpn.example.com",
				SSHPort:       443,
				SSHUser:       "user",
				SSHPass:       "pass",
				WSHost:        "vpn.example.com",
				WSPath:        "/",
				TLS:           false,
				SNI:           "",
				AllowInsecure: false,
				ProxyHost:     "127.0.0.1",
				ProxyPort:     8080,
				Payload:       "CONNECT [host_port] HTTP/1.1[crlf]Host: [host][crlf][crlf]",
				TCPNoDelay:    true,
			},
		},
	}
}

func (m *Manager) Get() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := m.cfg
	cp.DomainWhitelist = append([]string(nil), m.cfg.DomainWhitelist...)
	cp.DomainBlacklist = append([]string(nil), m.cfg.DomainBlacklist...)
	cp.IPRules = append([]IPRule(nil), m.cfg.IPRules...)
	cp.BypassIPs = append([]string(nil), m.cfg.BypassIPs...)
	cp.Profiles = append([]Profile(nil), m.cfg.Profiles...)
	if m.cfg.AutoStart != nil {
		v := *m.cfg.AutoStart
		cp.AutoStart = &v
	}
	return cp
}

func (m *Manager) GetActiveProfile() (Profile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.cfg.Profiles {
		if p.ID == m.cfg.ActiveProfile {
			return p, nil
		}
	}
	if len(m.cfg.Profiles) > 0 {
		return m.cfg.Profiles[0], nil
	}
	return Profile{}, errors.New("tidak ada profil tunnel yang tersedia")
}

func (m *Manager) Save(newCfg Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if newCfg.WebPort <= 0 {
		newCfg.WebPort = 8080
	}
	if newCfg.RedirPort <= 0 {
		newCfg.RedirPort = 1081
	}
	if newCfg.DNSPort <= 0 {
		newCfg.DNSPort = 5354
	}
	if newCfg.ReconnectDelay <= 0 {
		newCfg.ReconnectDelay = 3
	}
	if newCfg.KeepaliveSec <= 0 {
		newCfg.KeepaliveSec = 5
	}
	if newCfg.GeositePath == "" {
		newCfg.GeositePath = "/etc/sshproxies/geosite.dat"
	}
	if newCfg.AutoStart == nil {
		t := true
		newCfg.AutoStart = &t
	}
	if newCfg.DomainWhitelist == nil {
		newCfg.DomainWhitelist = []string{}
	}
	if newCfg.DomainBlacklist == nil {
		newCfg.DomainBlacklist = []string{}
	}
	if newCfg.IPRules == nil {
		newCfg.IPRules = []IPRule{}
	}
	if newCfg.DefaultIPRule.DownloadKBps < 0 {
		newCfg.DefaultIPRule.DownloadKBps = 0
	}
	if newCfg.DefaultIPRule.UploadKBps < 0 {
		newCfg.DefaultIPRule.UploadKBps = 0
	}
	if newCfg.BypassIPs == nil {
		newCfg.BypassIPs = []string{}
	}

	data, err := json.MarshalIndent(newCfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(m.path, data, 0644); err != nil {
		return err
	}
	m.cfg = newCfg
	return nil
}
