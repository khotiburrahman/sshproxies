package sshclient

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"unsafe"

	"github.com/username/sshproxies/internal/config"
	"github.com/username/sshproxies/internal/logger"
)

const soOriginalDst = 80

type sockaddrIn struct {
	Family uint16
	Port   [2]byte
	Addr   [4]byte
	Zero   [8]byte
}

type RedirServer struct {
	cfgMgr    *config.Manager
	tunnelMgr *Manager
	ln        net.Listener
}

func NewRedirServer(cfgMgr *config.Manager, tunnelMgr *Manager) *RedirServer {
	return &RedirServer{cfgMgr: cfgMgr, tunnelMgr: tunnelMgr}
}

func (r *RedirServer) Start() error {
	port := r.cfgMgr.Get().RedirPort
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	r.ln = ln
	logger.Log("[REDIR] Transparent TCP proxy mendengarkan di 0.0.0.0:%d", port)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go r.handleConn(conn)
		}
	}()
	return nil
}

func (r *RedirServer) Stop() {
	if r.ln != nil {
		_ = r.ln.Close()
	}
}

func (r *RedirServer) handleConn(clientConn net.Conn) {
	defer clientConn.Close()

	origDst, err := getOriginalDst(clientConn)
	if err != nil {
		return
	}

	remoteConn, err := r.tunnelMgr.Dial("tcp", origDst)
	if err != nil {
		return
	}
	defer remoteConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	// Upload (Client -> SSH)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(remoteConn, clientConn)
		r.tunnelMgr.TxBytes.Add(uint64(n))
	}()

	// Download (SSH -> Client)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(clientConn, remoteConn)
		r.tunnelMgr.RxBytes.Add(uint64(n))
	}()

	wg.Wait()
}

func getOriginalDst(conn net.Conn) (string, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return "", fmt.Errorf("bukan koneksi TCP")
	}

	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return "", err
	}

	var addr sockaddrIn
	var sockErr error
	size := uint32(unsafe.Sizeof(addr))

	err = rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			syscall.IPPROTO_IP,
			soOriginalDst,
			uintptr(unsafe.Pointer(&addr)),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	})
	if err != nil {
		return "", err
	}
	if sockErr != nil {
		return "", sockErr
	}

	port := binary.BigEndian.Uint16(addr.Port[:])
	ip := net.IPv4(addr.Addr[0], addr.Addr[1], addr.Addr[2], addr.Addr[3])
	return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), nil
}
