//go:build !linux

package proxy

import (
	"context"
	"net"
)

// Only linux marks sockets for policy routing; elsewhere the mark is unused.
func ovpnListenUdp(ctx context.Context, network string, addr string, mark int) (*net.UDPConn, error) {
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}
