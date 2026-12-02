package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/username/sshproxies/internal/config"
	"github.com/username/sshproxies/internal/logger"
	"github.com/username/sshproxies/internal/sshclient"
)

type cacheEntry struct {
	resp      []byte
	expiresAt time.Time
}

type Forwarder struct {
	cfgMgr    *config.Manager
	tunnelMgr *sshclient.Manager
	udpConn   *net.UDPConn
	tcpLn     net.Listener

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

func NewForwarder(cfgMgr *config.Manager, tunnelMgr *sshclient.Manager) *Forwarder {
	return &Forwarder{
		cfgMgr:    cfgMgr,
		tunnelMgr: tunnelMgr,
		cache:     make(map[string]cacheEntry),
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

	logger.Log("[DNS] DNS Forwarder aktif pada UDP/TCP port %d (via SSH Tunnel)", port)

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
}

func (f *Forwarder) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := f.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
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
	txID := query[:2]
	cacheKey := string(query[2:])

	if cfg.DNSCache {
		f.mu.RLock()
		entry, ok := f.cache[cacheKey]
		f.mu.RUnlock()
		if ok && time.Now().Before(entry.expiresAt) {
			out := append([]byte(nil), entry.resp...)
			copy(out[:2], txID)
			return out, nil
		}
	}

	upstreams := []string{cfg.PrimaryDNS}
	if cfg.SecondaryDNS != "" && cfg.SecondaryDNS != cfg.PrimaryDNS {
		upstreams = append(upstreams, cfg.SecondaryDNS)
	}

	var lastErr error
	for _, dnsIP := range upstreams {
		if dnsIP == "" {
			continue
		}
		resp, err := f.queryOverSSH(dnsIP, query)
		if err == nil {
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

// queryOverSSH mengirim paket DNS melalui protokol DNS-over-TCP di dalam jalur SSH
func (f *Forwarder) queryOverSSH(dnsIP string, query []byte) ([]byte, error) {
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
	if respLen == 0 || respLen > 4096 {
		return nil, errors.New("panjang respons DNS tidak valid")
	}

	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
