package injector

import (
	"fmt"
	"strconv"
	"strings"
)

// BuildPayloadChunks menerjemahkan tag payload menjadi potongan byte siap kirim.
func BuildPayloadChunks(template, sshHost string, sshPort int, extraVars ...string) [][]byte {
	if strings.TrimSpace(template) == "" {
		template = "CONNECT [host_port] HTTP/1.1[crlf]Host: [host][crlf][crlf]"
	}

	wsHost := sshHost
	wsPath := "/"
	if len(extraVars) > 0 && strings.TrimSpace(extraVars[0]) != "" {
		wsHost = strings.TrimSpace(extraVars[0])
	}
	if len(extraVars) > 1 && strings.TrimSpace(extraVars[1]) != "" {
		wsPath = strings.TrimSpace(extraVars[1])
		if !strings.HasPrefix(wsPath, "/") {
			wsPath = "/" + wsPath
		}
	}

	hostPort := fmt.Sprintf("%s:%d", sshHost, sshPort)
	r := strings.NewReplacer(
		"[crlf]", "\r\n",
		"[lf]", "\n",
		"[cr]", "\r",
		"[host_port]", hostPort,
		"[host]", sshHost,
		"[port]", strconv.Itoa(sshPort),
		"[ws_host]", wsHost,
		"[ws_path]", wsPath,
		"[protocol]", "HTTP/1.1",
		"[ua]", "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
		"[raw]", fmt.Sprintf("CONNECT %s HTTP/1.1", hostPort),
	)

	rendered := r.Replace(template)
	rendered = strings.ReplaceAll(rendered, "[delay_split]", "[split]")
	parts := strings.Split(rendered, "[split]")

	chunks := make([][]byte, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			chunks = append(chunks, []byte(p))
		}
	}
	return chunks
}
