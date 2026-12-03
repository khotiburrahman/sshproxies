package tunnel

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
)

const (
	trojanCmdTCP = 0x01

	trojanAtypIPv4   = 0x01
	trojanAtypDomain = 0x03
	trojanAtypIPv6   = 0x04
)

// HashTrojanPassword menghitung 56-byte lowercase hex SHA224 sesuai spesifikasi Trojan.
func HashTrojanPassword(password string) [56]byte {
	sum := sha256.Sum224([]byte(password))
	var out [56]byte
	hex.Encode(out[:], sum[:])
	return out
}

// WrapTrojan mengirim header Trojan TCP di atas koneksi WebSocket dan mengembalikan stream siap pakai.
func WrapTrojan(wsConn net.Conn, passHash [56]byte, targetAddr string) (net.Conn, error) {
	addrPart, err := encodeTrojanAddr(targetAddr)
	if err != nil {
		return nil, err
	}

	// Format Trojan Request: [56-byte SHA224 hex][\r\n][Cmd 0x01][ATYP][Addr][Port 2B][\r\n]
	hdr := make([]byte, 0, 61+len(addrPart))
	hdr = append(hdr, passHash[:]...)
	hdr = append(hdr, '\r', '\n', trojanCmdTCP)
	hdr = append(hdr, addrPart...)
	hdr = append(hdr, '\r', '\n')

	if _, err := wsConn.Write(hdr); err != nil {
		return nil, err
	}

	return wsConn, nil
}

func encodeTrojanAddr(targetAddr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("port target tidak valid: %s", portStr)
	}

	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out := make([]byte, 0, 7)
			out = append(out, trojanAtypIPv4)
			out = append(out, ip4...)
			out = append(out, portBuf[:]...)
			return out, nil
		}
		if ip16 := ip.To16(); ip16 != nil {
			out := make([]byte, 0, 19)
			out = append(out, trojanAtypIPv6)
			out = append(out, ip16...)
			out = append(out, portBuf[:]...)
			return out, nil
		}
	}

	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("panjang domain target tidak valid: %d", len(host))
	}

	out := make([]byte, 0, 4+len(host))
	out = append(out, trojanAtypDomain, byte(len(host)))
	out = append(out, host...)
	out = append(out, portBuf[:]...)
	return out, nil
}
