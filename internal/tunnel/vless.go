package tunnel

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

const (
	vlessVersion = 0x00
	vlessCmdTCP  = 0x01

	vlessAtypIPv4   = 0x01
	vlessAtypDomain = 0x02
	vlessAtypIPv6   = 0x03
)

// ParseUUID mengubah string UUID (dengan atau tanpa tanda hubung) menjadi 16-byte array.
func ParseUUID(raw string) ([16]byte, error) {
	var out [16]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "-", "")
	if len(cleaned) != 32 {
		return out, errors.New("UUID VLESS harus 32 karakter hex (16 byte)")
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return out, fmt.Errorf("format UUID VLESS tidak valid: %w", err)
	}
	copy(out[:], b)
	return out, nil
}

type vlessConn struct {
	net.Conn
	respHeaderRead bool
}

// WrapVLESS mengirim header VLESS TCP di atas koneksi WebSocket dan mengembalikan stream siap pakai.
func WrapVLESS(wsConn net.Conn, uuid [16]byte, targetAddr string) (net.Conn, error) {
	addrPart, err := encodeVLESSAddr(targetAddr)
	if err != nil {
		return nil, err
	}

	// Format VLESS Request: [Version 0x00][UUID 16B][AddonsLen 0x00][Cmd 0x01][Port 2B][ATYP 1B][Addr]
	hdr := make([]byte, 0, 19+len(addrPart))
	hdr = append(hdr, vlessVersion)
	hdr = append(hdr, uuid[:]...)
	hdr = append(hdr, 0x00) // Addons length = 0
	hdr = append(hdr, vlessCmdTCP)
	hdr = append(hdr, addrPart...)

	if _, err := wsConn.Write(hdr); err != nil {
		return nil, err
	}

	return &vlessConn{Conn: wsConn}, nil
}

func (v *vlessConn) Read(p []byte) (int, error) {
	if !v.respHeaderRead {
		var respHdr [2]byte
		if _, err := io.ReadFull(v.Conn, respHdr[:]); err != nil {
			return 0, err
		}
		if respHdr[0] != vlessVersion {
			return 0, fmt.Errorf("versi respons VLESS tidak cocok: 0x%02x", respHdr[0])
		}
		addonsLen := int(respHdr[1])
		if addonsLen > 0 {
			addons := make([]byte, addonsLen)
			if _, err := io.ReadFull(v.Conn, addons); err != nil {
				return 0, err
			}
		}
		v.respHeaderRead = true
	}
	return v.Conn.Read(p)
}

func encodeVLESSAddr(targetAddr string) ([]byte, error) {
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
			out = append(out, portBuf[:]...)
			out = append(out, vlessAtypIPv4)
			out = append(out, ip4...)
			return out, nil
		}
		if ip16 := ip.To16(); ip16 != nil {
			out := make([]byte, 0, 19)
			out = append(out, portBuf[:]...)
			out = append(out, vlessAtypIPv6)
			out = append(out, ip16...)
			return out, nil
		}
	}

	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("panjang domain target tidak valid: %d", len(host))
	}

	out := make([]byte, 0, 4+len(host))
	out = append(out, portBuf[:]...)
	out = append(out, vlessAtypDomain, byte(len(host)))
	out = append(out, host...)
	return out, nil
}
