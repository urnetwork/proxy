//go:build !linux

package proxy

import (
	"net"
	"net/netip"
)

// Only linux conntrack records the destination a nat rewrote. Elsewhere the
// connection's local address is the address the client reached.
func socksOriginalDestination(conn net.Conn) (netip.AddrPort, bool) {
	return netip.AddrPort{}, false
}
