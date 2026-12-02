package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/khotiburrahman/sshproxies/internal/config"
	"github.com/khotiburrahman/sshproxies/internal/limiter"
	"github.com/khotiburrahman/sshproxies/internal/logger"
	"github.com/khotiburrahman/sshproxies/internal/sshclient"
)

type cacheEntry struct {
	resp      []byte
	expiresAt time.Time
}

type Forwarder struct {
	cfgMgr     *config.Manager
	tunnelMgr  *sshclient.Manager
	limMgr     *limiter.Manager
	geosite    *GeositeManager
	udpConn    *net.UDPConn
	tcpLn      net.Listener
	httpClient *http.Client
	transport  *http.Transport

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

func NewForwarder(cfgMgr *config.Manager, tunnelMgr *sshclient.Manager, limMgr *limiter.Manager) *Forwarder {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return tunnelMgr.Dial(network, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfgMgr.Get().DoHInsecure,
		},
	}

	return &Forwarder{
		cfgMgr:    cfgMgr,
		tunnelMgr: tunnelMgr,
		limMgr:    limMgr,
		geosite:   NewGeositeManager(cfgMgr, tunnelMgr),
		transport: tr,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   8 * time.Second,
		},
		cache: make(map[string]cacheEntry),
	}
}

func (f *Forwarder) Start() error {
	port := f.cfgMgr.Get().DNSPort
	addr := fmt.Sprintf("0.0.0.0:%d", port)

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	f.udpConn = udpConn

	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		_ = udpConn.Close()
		return err
	}
	f.tcpLn = tcpLn

	logger.Log("[DNS] DNS Forwarder aktif pada UDP/TCP port %d (DoH + Geosite + Whitelist/Blacklist)", port)

	go f.serveUDP()
	go f.serveTCP()
	return nil
}

func (f *Forwarder) Stop() {
	if f.udpConn != nil {
		_ = f.udpConn.Close()
	}
	if f.tcpLn != nil {
		_ = f.tcpLn.Close()
	}
	if f.transport != nil {
		f.transport.CloseIdleConnections()
	}
}

func (f *Forwarder) ResetConnections() {
	if f.transport != nil {
		f.transport.CloseIdleConnections()
	}
}

func (f *Forwarder) ClearCache() {
	f.mu.Lock()
	f.cache = make(map[string]cacheEntry)
	f.mu.Unlock()
}

func (f *Forwarder) ReloadGeosite() {
	cfg := f.cfgMgr.Get()
	if !cfg.GeositeEnabled {
		f.geosite.Clear()
		return
	}
	if err := f.geosite.LoadFromDisk(); err != nil {
		go f.geosite.UpdateFromURL()
	}
}

func (f *Forwarder) UpdateGeosite() {
	go f.geosite.UpdateFromURL()
}

func (f *Forwarder) GeositeStatus() GeositeInfo {
	return f.geosite.GetStatus()
}

func (f *Forwarder) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := f.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if clientAddr != nil && f.limMgr.IsBlocked(clientAddr.IP.String()) {
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			resp, err := f.resolve(query)
			if err == nil && len(resp) > 0 {
				_, _ = f.udpConn.WriteToUDP(resp, clientAddr)
			}
		}()
	}
}

func (f *Forwarder) serveTCP() {
	for {
		conn, err := f.tcpLn.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			if host, _, err := net.SplitHostPort(c.RemoteAddr().String()); err == nil {
				if f.limMgr.IsBlocked(host) {
					return
				}
			}
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))

			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			qLen := binary.BigEndian.Uint16(lenBuf[:])
			if qLen == 0 || qLen > 4096 {
				return
			}
			query := make([]byte, qLen)
			if _, err := io.ReadFull(c, query); err != nil {
				return
			}

			resp, err := f.resolve(query)
			if err != nil {
				return
			}

			var respLen [2]byte
			binary.BigEndian.PutUint16(respLen[:], uint16(len(resp)))
			_, _ = c.Write(respLen[:])
			_, _ = c.Write(resp)
		}(conn)
	}
}

func (f *Forwarder) resolve(query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("paket DNS tidak valid")
	}

	cfg := f.cfgMgr.Get()
	domain, qType, qEnd, ok := parseDNSQuestion(query)
	if ok && domain != "" {
		// 1. Whitelist selalu menang
		if !matchDomainList(domain, cfg.DomainWhitelist) {
			// 2. Blacklist manual atau Geosite AdBlock
			if matchDomainList(domain, cfg.DomainBlacklist) || f.geosite.Match(domain) {
				return buildBlockedDNSResponse(query, qType, qEnd), nil
			}
		}
	}

	if f.transport.TLSClientConfig.InsecureSkipVerify != cfg.DoHInsecure {
		f.transport.TLSClientConfig.InsecureSkipVerify = cfg.DoHInsecure
		f.transport.CloseIdleConnections()
	}

	txID := append([]byte(nil), query[:2]...)
	cacheKey := string(query[2:])

	if cfg.DNSCache {
		f.mu.RLock()
		entry, found := f.cache[cacheKey]
		f.mu.RUnlock()
		if found && time.Now().Before(entry.expiresAt) {
			out := append([]byte(nil), entry.resp...)
			copy(out[:2], txID)
			return out, nil
		}
	}

	upstreams := []string{strings.TrimSpace(cfg.PrimaryDNS)}
	sec := strings.TrimSpace(cfg.SecondaryDNS)
	if sec != "" && sec != upstreams[0] {
		upstreams = append(upstreams, sec)
	}

	var lastErr error
	for _, upstream := range upstreams {
		if upstream == "" {
			continue
		}

		var resp []byte
		var err error

		if strings.HasPrefix(upstream, "https://") || strings.HasPrefix(upstream, "http://") {
			resp, err = f.queryDoH(upstream, query, txID)
		} else {
			resp, err = f.queryOverSSH(upstream, query, txID)
		}

		if err == nil && len(resp) >= 12 {
			if cfg.DNSCache {
				f.mu.Lock()
				if len(f.cache) > 2000 {
					f.cache = make(map[string]cacheEntry)
				}
				f.cache[cacheKey] = cacheEntry{
					resp:      append([]byte(nil), resp...),
					expiresAt: time.Now().Add(60 * time.Second),
				}
				f.mu.Unlock()
			}
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func matchDomainList(domain string, list []string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	for _, raw := range list {
		rule := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		rule = strings.TrimPrefix(rule, "*.")
		if rule == "" {
			continue
		}
		if d == rule || strings.HasSuffix(d, "."+rule) {
			return true
		}
	}
	return false
}

func parseDNSQuestion(pkt []byte) (domain string, qType uint16, qEnd int, ok bool) {
	if len(pkt) < 17 {
		return "", 0, 0, false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return "", 0, 0, false
	}

	idx := 12
	var labels []string
	for idx < len(pkt) {
		l := int(pkt[idx])
		if l == 0 {
			idx++
			break
		}
		if (l & 0xC0) != 0 {
			return "", 0, 0, false
		}
		idx++
		if idx+l > len(pkt) {
			return "", 0, 0, false
		}
		labels = append(labels, string(pkt[idx:idx+l]))
		idx += l
	}

	if idx+4 > len(pkt) {
		return "", 0, 0, false
	}
	qType = binary.BigEndian.Uint16(pkt[idx : idx+2])
	qEnd = idx + 4
	return strings.Join(labels, "."), qType, qEnd, true
}

func buildBlockedDNSResponse(query []byte, qType uint16, qEnd int) []byte {
	resp := make([]byte, 0, qEnd+32)
	resp = append(resp, query[:qEnd]...)

	resp[2] = 0x81
	resp[3] = 0x80
	resp[4], resp[5] = 0x00, 0x01
	resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0

	if qType == 1 { // IPv4 (A) -> 0.0.0.0
		resp[6], resp[7] = 0x00, 0x01
		resp = append(resp,
			0xC0, 0x0C,
			0x00, 0x01,
			0x00, 0x01,
			0x00, 0x00, 0x00, 0x1E,
			0x00, 0x04,
			0x00, 0x00, 0x00, 0x00,
		)
	} else if qType == 28 { // IPv6 (AAAA) -> ::
		resp[6], resp[7] = 0x00, 0x01
		resp = append(resp,
			0xC0, 0x0C,
			0x00, 0x1C,
			0x00, 0x01,
			0x00, 0x00, 0x00, 0x1E,
			0x00, 0x10,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		)
	} else {
		resp[6], resp[7] = 0x00, 0x00
	}
	return resp
}

func (f *Forwarder) queryDoH(dohURL string, query, txID []byte) ([]byte, error) {
	wireQuery := append([]byte(nil), query...)
	wireQuery[0] = 0
	wireQuery[1] = 0

	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(wireQuery))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	respHTTP, err := f.httpClient.Do(req)
	if err != nil {
		f.transport.CloseIdleConnections()
		return nil, err
	}
	defer respHTTP.Body.Close()

	if respHTTP.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP status %d", respHTTP.StatusCode)
	}

	resp, err := io.ReadAll(io.LimitReader(respHTTP.Body, 4096))
	if err != nil {
		return nil, err
	}
	if len(resp) < 12 {
		return nil, errors.New("respons DoH terlalu pendek")
	}

	copy(resp[:2], txID)
	return resp, nil
}

func (f *Forwarder) queryOverSSH(dnsIP string, query, txID []byte) ([]byte, error) {
	conn, err := f.tunnelMgr.Dial("tcp", net.JoinHostPort(dnsIP, "53"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

	pkt := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(pkt[:2], uint16(len(query)))
	copy(pkt[2:], query)

	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := binary.BigEndian.Uint16(lenBuf[:])
	if respLen < 12 || respLen > 4096 {
		return nil, errors.New("panjang respons DNS tidak valid")
	}

	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	copy(resp[:2], txID)
	return resp, nil
}
