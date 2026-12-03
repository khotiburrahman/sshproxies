package injector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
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

	chunks := BuildPayloadChunks(prof.Payload, prof.SSHHost, prof.SSHPort, prof.WSHost, prof.WSPath)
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

// DialWebSocketWithPayload membuka koneksi TCP ber-mark 0x162 ke Remote Proxy / Edge CDN.
// Untuk mode TLS, koneksi dibungkus crypto/tls (SNI + ALPN http/1.1) sebelum WS Upgrade.
// Untuk mode Non-TLS, mendukung pengiriman split payload Blok 1 dan drain bersih respons HTTP/1.1 301
// sebelum handshake Upgrade: websocket hingga menerima HTTP/1.1 101 Switching Protocols.
func DialWebSocketWithPayload(ctx context.Context, prof config.Profile, timeout time.Duration) (*DialResult, error) {
	serverIP, err := resolveIPv4(ctx, prof.SSHHost)
	if err != nil {
		return nil, classifyDialError("DNS/Server Target", prof.SSHHost, err)
	}

	dialHost := prof.SSHHost
	dialIP := serverIP
	dialPort := prof.SSHPort
	proxyIP := ""

	if strings.TrimSpace(prof.ProxyHost) != "" {
		resolvedProxy, err := resolveIPv4(ctx, prof.ProxyHost)
		if err != nil {
			return nil, classifyDialError("DNS/Edge CDN Proxy", prof.ProxyHost, err)
		}
		dialHost = prof.ProxyHost
		dialIP = resolvedProxy
		dialPort = prof.ProxyPort
		proxyIP = resolvedProxy
	}

	targetAddr := net.JoinHostPort(dialIP, strconv.Itoa(dialPort))
	d := newMarkedDialer(timeout)
	rawConn, err := d.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, classifyDialError("Edge CDN / Remote Proxy", fmt.Sprintf("%s (%s)", dialHost, targetAddr), err)
	}
	if tcpConn, ok := rawConn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(prof.TCPNoDelay)
	}

	isTLS := prof.TLS || strings.HasSuffix(strings.ToLower(strings.TrimSpace(prof.Mode)), "_tls")

	wsHost := strings.TrimSpace(prof.WSHost)
	if wsHost == "" {
		if strings.TrimSpace(prof.SNI) != "" {
			wsHost = strings.TrimSpace(prof.SNI)
		} else {
			wsHost = strings.TrimSpace(prof.SSHHost)
		}
	}

	wsPath := strings.TrimSpace(prof.WSPath)
	if wsPath == "" {
		wsPath = "/"
	} else if !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}

	var streamConn net.Conn = rawConn

	if isTLS {
		sni := strings.TrimSpace(prof.SNI)
		if sni == "" {
			sni = wsHost
		}

		tlsCfg := &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: prof.AllowInsecure,
			NextProtos:         []string{"http/1.1"},
			MinVersion:         tls.VersionTLS12,
		}

		tlsConn := tls.Client(rawConn, tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, timeout)
		err := tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err != nil {
			rawConn.Close()
			return nil, fmt.Errorf("[WS-TLS] Handshake TLS gagal ke %s (SNI: %s): %v", targetAddr, sni, err)
		}
		streamConn = tlsConn
	}

	br := bufio.NewReaderSize(streamConn, 8192)
	var chunks [][]byte
	if !isTLS && strings.TrimSpace(prof.Payload) != "" {
		chunks = BuildPayloadChunks(prof.Payload, prof.SSHHost, prof.SSHPort, wsHost, wsPath)
	}

	// Tahap 1 (Non-TLS): Kirim split payload Blok 1 (jika ada) & drain bersih respons HTTP/1.1 301
	if !isTLS && len(chunks) > 0 {
		_ = streamConn.SetWriteDeadline(time.Now().Add(timeout))
		_, err := streamConn.Write(chunks[0])
		_ = streamConn.SetWriteDeadline(time.Time{})
		if err != nil {
			streamConn.Close()
			return nil, classifyDialError("Kirim Split Payload Blok 1", targetAddr, err)
		}

		statusCode, statusLine, drainedBytes, err := drainHTTPResponse(br, streamConn, timeout)
		if err != nil {
			streamConn.Close()
			return nil, err
		}

		if statusCode == 101 {
			logger.Log("[WS-INJECTOR] Upgrade 101 langsung tercapai pada Blok 1 (%s)", statusLine)
			return &DialResult{
				Conn:     &bufferedConn{Conn: streamConn, r: br},
				ServerIP: serverIP,
				ProxyIP:  proxyIP,
			}, nil
		}

		logger.Log("[WS-INJECTOR] Blok 1 menerima '%s' (body %d byte di-drain bersih)", statusLine, drainedBytes)
	}

	// Tahap 2: Kirim handshake HTTP Upgrade: websocket
	var upgradeReq []byte
	if len(chunks) > 1 && bytes.Contains(bytes.ToLower(chunks[1]), []byte("upgrade: websocket")) {
		upgradeReq = chunks[1]
	} else {
		var keyBytes [16]byte
		if _, err := rand.Read(keyBytes[:]); err != nil {
			streamConn.Close()
			return nil, err
		}
		secKey := base64.StdEncoding.EncodeToString(keyBytes[:])

		reqStr := fmt.Sprintf(
			"GET %s HTTP/1.1\r\n"+
				"Host: %s\r\n"+
				"Upgrade: websocket\r\n"+
				"Connection: Upgrade\r\n"+
				"Sec-WebSocket-Key: %s\r\n"+
				"Sec-WebSocket-Version: 13\r\n"+
				"User-Agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36\r\n\r\n",
			wsPath, wsHost, secKey,
		)
		upgradeReq = []byte(reqStr)
	}

	_ = streamConn.SetWriteDeadline(time.Now().Add(timeout))
	_, err = streamConn.Write(upgradeReq)
	_ = streamConn.SetWriteDeadline(time.Time{})
	if err != nil {
		streamConn.Close()
		return nil, classifyDialError("Kirim Handshake WebSocket", targetAddr, err)
	}

	statusCode, statusLine, _, err := drainHTTPResponse(br, streamConn, timeout)
	if err != nil {
		streamConn.Close()
		return nil, err
	}
	if statusCode != 101 {
		streamConn.Close()
		return nil, fmt.Errorf("[WS-INJECTOR] Handshake WebSocket gagal: server membalas '%s' (harus 101 Switching Protocols)", statusLine)
	}

	return &DialResult{
		Conn:     &bufferedConn{Conn: streamConn, r: br},
		ServerIP: serverIP,
		ProxyIP:  proxyIP,
	}, nil
}

// drainHTTPResponse membaca status line, seluruh header HTTP hingga CRLF kosong,
// serta melakukan drain tuntas seluruh body (Content-Length atau chunked) kecuali status 101.
func drainHTTPResponse(br *bufio.Reader, conn net.Conn, timeout time.Duration) (int, string, int64, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	line, err := br.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, "", 0, errors.New("[WS-INJECTOR] Koneksi ditutup (EOF) sebelum menerima header HTTP")
		}
		return 0, "", 0, fmt.Errorf("[WS-INJECTOR] Gagal membaca status HTTP: %w", err)
	}

	statusLine := strings.TrimSpace(line)
	if !strings.HasPrefix(statusLine, "HTTP/") {
		return 0, statusLine, 0, fmt.Errorf("[WS-INJECTOR] Respons bukan protokol HTTP: %q", statusLine)
	}

	parts := strings.Fields(statusLine)
	if len(parts) < 2 {
		return 0, statusLine, 0, fmt.Errorf("[WS-INJECTOR] Format status HTTP tidak valid: %q", statusLine)
	}
	statusCode, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, statusLine, 0, fmt.Errorf("[WS-INJECTOR] Kode status HTTP tidak valid: %q", statusLine)
	}

	var contentLength int64 = -1
	isChunked := false
	headerBytes := len(line)

	for {
		hLine, err := br.ReadString('\n')
		if err != nil {
			return statusCode, statusLine, 0, fmt.Errorf("[WS-INJECTOR] Terputus saat membaca header HTTP (%s): %w", statusLine, err)
		}
		headerBytes += len(hLine)
		if headerBytes > maxDrainBytes {
			return statusCode, statusLine, 0, fmt.Errorf("[WS-INJECTOR] Header HTTP melebihi batas 64KB (%s)", statusLine)
		}

		trimmed := strings.TrimRight(hLine, "\r\n")
		if trimmed == "" {
			break // Akhir header HTTP (\r\n\r\n)
		}

		if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
			k := strings.ToLower(strings.TrimSpace(trimmed[:colon]))
			v := strings.TrimSpace(trimmed[colon+1:])
			switch k {
			case "content-length":
				if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
					contentLength = n
				}
			case "transfer-encoding":
				if strings.Contains(strings.ToLower(v), "chunked") {
					isChunked = true
				}
			}
		}
	}

	// Status 101 Switching Protocols tidak memiliki body HTTP
	if statusCode == 101 {
		return statusCode, statusLine, 0, nil
	}

	var drained int64
	if isChunked {
		for {
			szLine, err := br.ReadString('\n')
			if err != nil {
				return statusCode, statusLine, drained, fmt.Errorf("[WS-INJECTOR] Gagal membaca chunk size (%s): %w", statusLine, err)
			}
			szStr := strings.TrimSpace(szLine)
			if semi := strings.IndexByte(szStr, ';'); semi != -1 {
				szStr = szStr[:semi]
			}
			chunkSize, err := strconv.ParseInt(szStr, 16, 64)
			if err != nil || chunkSize < 0 {
				return statusCode, statusLine, drained, fmt.Errorf("[WS-INJECTOR] Chunk size tidak valid (%q) pada %s", szLine, statusLine)
			}
			if chunkSize == 0 {
				for {
					tr, err := br.ReadString('\n')
					if err != nil {
						return statusCode, statusLine, drained, err
					}
					if strings.TrimRight(tr, "\r\n") == "" {
						break
					}
				}
				break
			}
			n, err := io.CopyN(io.Discard, br, chunkSize)
			drained += n
			if err != nil {
				return statusCode, statusLine, drained, fmt.Errorf("[WS-INJECTOR] Gagal drain chunk body (%s): %w", statusLine, err)
			}
			if _, err := br.ReadString('\n'); err != nil {
				return statusCode, statusLine, drained, err
			}
		}
	} else if contentLength > 0 {
		if contentLength > maxDrainBytes*4 {
			return statusCode, statusLine, 0, fmt.Errorf("[WS-INJECTOR] Body %s terlalu besar (%d byte)", statusLine, contentLength)
		}
		n, err := io.CopyN(io.Discard, br, contentLength)
		drained += n
		if err != nil {
			return statusCode, statusLine, drained, fmt.Errorf("[WS-INJECTOR] Gagal drain body %s (%d/%d byte): %w", statusLine, n, contentLength, err)
		}
	}

	return statusCode, statusLine, drained, nil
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
