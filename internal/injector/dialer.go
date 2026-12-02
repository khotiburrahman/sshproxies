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

	"github.com/username/sshproxies/internal/config"
	"github.com/username/sshproxies/internal/logger"
)

const maxDrainBytes = 65536 // Batas maksimal drain header/body HTTP sebelum banner SSH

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

func DialSSHWithPayload(ctx context.Context, prof config.Profile, timeout time.Duration) (*DialResult, error) {
	sshIP, err := resolveIPv4(ctx, prof.SSHHost)
	if err != nil {
		return nil, fmt.Errorf("gagal resolve host SSH (%s): %w", prof.SSHHost, err)
	}

	if prof.Mode == "ssh_direct" || strings.TrimSpace(prof.ProxyHost) == "" {
		target := net.JoinHostPort(sshIP, fmt.Sprintf("%d", prof.SSHPort))
		logger.Log("[DIALER] Direct SSH menuju %s (%s)", prof.SSHHost, target)

		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, err
		}
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.SetNoDelay(prof.TCPNoDelay)
		}
		return &DialResult{Conn: conn, ServerIP: sshIP}, nil
	}

	proxyIP, err := resolveIPv4(ctx, prof.ProxyHost)
	if err != nil {
		return nil, fmt.Errorf("gagal resolve host Proxy (%s): %w", prof.ProxyHost, err)
	}

	proxyAddr := net.JoinHostPort(proxyIP, fmt.Sprintf("%d", prof.ProxyPort))
	logger.Log("[INJECTOR] Menghubungi Remote Proxy %s (%s)", prof.ProxyHost, proxyAddr)

	d := net.Dialer{Timeout: timeout}
	rawConn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("gagal terhubung ke proxy: %w", err)
	}
	if tcpConn, ok := rawConn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(prof.TCPNoDelay)
	}

	chunks := BuildPayloadChunks(prof.Payload, prof.SSHHost, prof.SSHPort)
	logger.Log("[INJECTOR] Mengirim %d blok payload ke proxy...", len(chunks))

	for i, chunk := range chunks {
		if _, err := rawConn.Write(chunk); err != nil {
			rawConn.Close()
			return nil, fmt.Errorf("gagal menulis payload blok %d: %w", i+1, err)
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

// drainUntilSSHBanner membuang seluruh respons HTTP (200, 301, 302, dll)
// hingga menemukan banner identifikasi "SSH-2.0-" atau "SSH-1.99-".
func drainUntilSSHBanner(conn net.Conn, timeout time.Duration) (net.Conn, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var buf bytes.Buffer
	tmp := make([]byte, 1024)
	loggedStatus := false

	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			data := buf.Bytes()

			if !loggedStatus {
				if idx := bytes.Index(data, []byte("\r\n")); idx > 0 {
					statusLine := strings.TrimSpace(string(data[:idx]))
					if strings.HasPrefix(statusLine, "HTTP/") {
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
				return nil, errors.New("batas drain 64KB terlampaui tanpa menemukan banner SSH-2.0-")
			}
		}

		if err != nil {
			return nil, fmt.Errorf("koneksi terputus saat drain respons proxy: %w", err)
		}
	}
}

func resolveIPv4(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("tidak ada record IPv4 untuk %s", host)
	}
	return ips[0].String(), nil
}
