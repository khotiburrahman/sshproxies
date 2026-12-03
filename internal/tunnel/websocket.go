package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA

	maxWSWriteChunk = 32768
	maxControlSize  = 125
)

// WSConn mengimplementasikan net.Conn di atas frame WebSocket RFC 6455.
type WSConn struct {
	net.Conn

	writeMu   sync.Mutex
	closeOnce sync.Once

	readMu      sync.Mutex
	frameRem    int64
	frameMasked bool
	frameMask   [4]byte
	maskIdx     int
}

func NewWSConn(conn net.Conn) *WSConn {
	return &WSConn{Conn: conn}
}

func (c *WSConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxWSWriteChunk {
			chunk = p[:maxWSWriteChunk]
		}
		if err := c.writeFrameLocked(wsOpBinary, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *WSConn) Ping() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	_ = c.Conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
	defer func() { _ = c.Conn.SetWriteDeadline(time.Time{}) }()
	return c.writeFrameLocked(wsOpPing, []byte("ping"))
}

func (c *WSConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.writeMu.Lock()
		_ = c.Conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_ = c.writeFrameLocked(wsOpClose, nil)
		c.writeMu.Unlock()
		err = c.Conn.Close()
	})
	return err
}

func (c *WSConn) writeFrameLocked(opcode byte, payload []byte) error {
	pLen := len(payload)
	var header [14]byte
	header[0] = 0x80 | (opcode & 0x0F) // FIN=1

	offset := 2
	switch {
	case pLen <= 125:
		header[1] = 0x80 | byte(pLen) // MASK=1
	case pLen <= 65535:
		header[1] = 0x80 | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(pLen))
		offset = 4
	default:
		header[1] = 0x80 | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(pLen))
		offset = 10
	}

	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}
	copy(header[offset:offset+4], maskKey[:])
	offset += 4

	frame := make([]byte, offset+pLen)
	copy(frame[:offset], header[:offset])
	for i := 0; i < pLen; i++ {
		frame[offset+i] = payload[i] ^ maskKey[i&3]
	}

	_, err := c.Conn.Write(frame)
	return err
}

func (c *WSConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	for c.frameRem == 0 {
		if err := c.nextDataFrameLocked(); err != nil {
			return 0, err
		}
	}

	toRead := len(p)
	if int64(toRead) > c.frameRem {
		toRead = int(c.frameRem)
	}

	n, err := c.Conn.Read(p[:toRead])
	if n > 0 {
		if c.frameMasked {
			for i := 0; i < n; i++ {
				p[i] ^= c.frameMask[c.maskIdx&3]
				c.maskIdx++
			}
		}
		c.frameRem -= int64(n)
	}
	return n, err
}

func (c *WSConn) nextDataFrameLocked() error {
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return err
		}

		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		length := int64(hdr[1] & 0x7F)

		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.Conn, ext[:]); err != nil {
				return err
			}
			length = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.Conn, ext[:]); err != nil {
				return err
			}
			uLen := binary.BigEndian.Uint64(ext[:])
			if uLen > 1<<30 {
				return errors.New("frame WebSocket melebihi batas ukuran")
			}
			length = int64(uLen)
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.Conn, maskKey[:]); err != nil {
				return err
			}
		}

		switch opcode {
		case wsOpContinuation, wsOpText, wsOpBinary:
			if length == 0 {
				continue
			}
			c.frameRem = length
			c.frameMasked = masked
			c.frameMask = maskKey
			c.maskIdx = 0
			return nil

		case wsOpPing:
			if length > maxControlSize {
				return errors.New("payload ping WebSocket terlalu besar")
			}
			pingData := make([]byte, length)
			if length > 0 {
				if _, err := io.ReadFull(c.Conn, pingData); err != nil {
					return err
				}
				if masked {
					for i := range pingData {
						pingData[i] ^= maskKey[i&3]
					}
				}
			}
			c.writeMu.Lock()
			_ = c.writeFrameLocked(wsOpPong, pingData)
			c.writeMu.Unlock()

		case wsOpPong:
			if length > maxControlSize {
				return errors.New("payload pong WebSocket terlalu besar")
			}
			if length > 0 {
				var discard [maxControlSize]byte
				if _, err := io.ReadFull(c.Conn, discard[:length]); err != nil {
					return err
				}
			}

		case wsOpClose:
			if length > 0 && length <= maxControlSize {
				var discard [maxControlSize]byte
				_, _ = io.ReadFull(c.Conn, discard[:length])
			}
			_ = c.Close()
			return io.EOF

		default:
			return fmt.Errorf("opcode WebSocket tidak dikenal: 0x%x", opcode)
		}
	}
}
