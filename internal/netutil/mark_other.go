//go:build !linux

package netutil

import "syscall"

const SocketMark = 0x162

func SetSocketMark(network, address string, c syscall.RawConn) error {
	return nil
}
