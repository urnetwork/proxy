//go:build linux

package proxy

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// Listens on udp with SO_MARK set, so the bridge's replies take the
// interface's routing table, as the WireGuard bridge's do (userwireguard
// conn.SetMark). A mark of 0 sets none.
func ovpnListenUdp(ctx context.Context, network string, addr string, mark int) (*net.UDPConn, error) {
	config := &net.ListenConfig{}
	if 0 < mark {
		config.Control = func(network string, address string, rawConn syscall.RawConn) error {
			var markErr error
			err := rawConn.Control(func(fd uintptr) {
				markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
			})
			if err != nil {
				return err
			}
			return markErr
		}
	}
	conn, err := config.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}
