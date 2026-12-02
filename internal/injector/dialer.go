package injector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/khotiburrahman/sshproxies/internal/config"
	"github.com/khotiburrahman/sshproxies/internal/logger"
	"github.com/khotiburrahman/sshproxies/internal/netutil"
)

const maxDrainBytes = 65536

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

type DialResult struct {
	Conn     net.Conn
	ServerIP string
	ProxyIP  string
}

func newMarkedDialer(timeout time.Duration) net.Dialer {
	return net.Dialer{
		Timeout: timeout,
		Control: netutil.SetSocketMark,
	}
}

func DialSSHWithPayload(ctx context.Context, prof config.Profile, timeout time.Duration) (*DialResult, error) {
	sshIP, err := resolveIPv4(ctx, prof.SSHHost)
	if err != nil {
		return nil, classifyDialError("DNS/Server SSH", prof.SSHHost, err)
	}

	if prof.Mode == "ssh_direct" || strings.TrimSpace(prof.ProxyHost) == "" {
		target := net.JoinHostPort(sshIP, fmt.Sprintf("%d", prof.SSHPort))
		logger.Log("[DIALER] Direct SSH menuju %s (%s)", prof.SSHHost, target)

		d := newMarkedDialer(timeout)
		conn, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, classifyDialError("Server SSH", target, err)
		}
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.SetNoDelay(prof.TCPNoDelay)
		}
		return &DialResult{Conn: conn, ServerIP: sshIP}, nil
	}

	proxyIP, err := resolveIPv4(ctx, prof.ProxyHost)
	if err != nil {
		return nil, classifyDialError("DNS/Remote Proxy", prof.ProxyHost, err)
	}

	proxyAddr := net.JoinHostPort(proxyIP, fmt.Sprintf("%d", prof.ProxyPort))
	logger.Log("[INJECTOR] Menghubungi Remote Proxy %s (%s)", prof.ProxyHost, proxyAddr)

	d := newMarkedDialer(timeout)
	rawConn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, classifyDialError("Remote Proxy", proxyAddr, err)
	}
	if tcpConn, ok := rawConn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(prof.TCPNoDelay)
	}

	chunks := BuildPayloadChunks(prof.Payload, prof.SSHHost, prof.SSHPort)
	logger.Log("[INJECTOR] Mengirim %d blok payload ke proxy...", len(chunks))

	for i, chunk := range chunks {
		if _, err := rawConn.Write(chunk); err != nil {
			rawConn.Close()
			return nil, classifyDialError("Kirim Payload", proxyAddr, err)
		}
		if i < len(chunks)-1 {
			time.Sleep(50 * time.Millisecond)
		}
	}

	wrappedConn, err := drainUntilSSHBanner(rawConn, timeout)
	if err != nil {
		rawConn.Close()
		return nil, err
	}

	return &DialResult{
		Conn:     wrappedConn,
		ServerIP: sshIP,
		ProxyIP:  proxyIP,
	}, nil
}

func classifyDialError(stage, target string, err error) error {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "network is unreachable"),
		strings.Contains(msg, "no route to host"),
		strings.Contains(msg, "connect: invalid argument"):
		return fmt.Errorf("[MODEM/WAN] Koneksi modem/internet hilang saat menghubungi %s (%s): %v", stage, target, err)
	case strings.Contains(msg, "i/o timeout"),
		strings.Contains(msg, "timed out"):
		return fmt.Errorf("[MODEM/WAN] Timeout menghubungi %s (%s) — sinyal/modem tidak merespons", stage, target)
	case strings.Contains(msg, "connection refused"):
		return fmt.Errorf("[PROXY/SERVER] Koneksi ditolak oleh %s (%s) — port tertutup atau salah", stage, target)
	case strings.Contains(msg, "no such host"),
		strings.Contains(msg, "temporary failure in name resolution"):
		return fmt.Errorf("[DNS/MODEM] Gagal resolve domain %s — modem belum terkoneksi internet", target)
	default:
		return fmt.Errorf("[%s] Gagal terhubung ke %s: %v", stage, target, err)
	}
}

func drainUntilSSHBanner(conn net.Conn, timeout time.Duration) (net.Conn, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var buf bytes.Buffer
	tmp := make([]byte, 1024)
	loggedStatus := false
	lastStatus := ""

	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			data := buf.Bytes()

			if !loggedStatus {
				if idx := bytes.Index(data, []byte("\r\n")); idx > 0 {
					statusLine := strings.TrimSpace(string(data[:idx]))
					if strings.HasPrefix(statusLine, "HTTP/") {
						lastStatus = statusLine
						logger.Log("[INJECTOR] Respons Proxy: %s (draining...)", statusLine)
						loggedStatus = true
					}
				}
			}

			sshIdx := bytes.Index(data, []byte("SSH-2.0-"))
			if sshIdx == -1 {
				sshIdx = bytes.Index(data, []byte("SSH-1.99-"))
			}

			if sshIdx != -1 {
				sshTail := append([]byte(nil), data[sshIdx:]...)
				bannerLine := string(sshTail)
				if nl := strings.IndexAny(bannerLine, "\r\n"); nl != -1 {
					bannerLine = bannerLine[:nl]
				}
				logger.Log("[INJECTOR] Banner SSH terdeteksi setelah drain %d byte: %s", sshIdx, bannerLine)

				return &bufferedConn{
					Conn: conn,
					r:    io.MultiReader(bytes.NewReader(sshTail), conn),
				}, nil
			}

			if buf.Len() > maxDrainBytes {
				return nil, fmt.Errorf("[INJECTOR] Batas drain 64KB terlampaui tanpa banner SSH-2.0- (status terakhir: %s)", lastStatus)
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				if lastStatus != "" {
					return nil, fmt.Errorf("[INJECTOR] Proxy memutus koneksi setelah mengirim '%s' (cek payload / bug host)", lastStatus)
				}
				return nil, errors.New("[INJECTOR] Proxy menutup koneksi (EOF) tanpa respons — cek port proxy atau IP/kuota modem")
			}
			return nil, fmt.Errorf("[INJECTOR] Koneksi terputus saat drain respons proxy: %v", err)
		}
	}
}

func resolveIPv4(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := newMarkedDialer(6 * time.Second)
			return d.DialContext(ctx, network, address)
		},
	}

	ips, err := resolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("tidak ada record IPv4 untuk %s", host)
	}
	return ips[0].String(), nil
}
