//go:build linux

package netutil

import "syscall"

// SocketMark adalah tanda fwmark untuk paket keluar milik sshproxies agar tidak looping di iptables OUTPUT.
const SocketMark = 0x162

// SetSocketMark menandai socket keluar dengan SO_MARK pada kernel Linux/OpenWrt.
func SetSocketMark(network, address string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, SocketMark)
	})
	if err != nil {
		return err
	}
	return sockErr
}
