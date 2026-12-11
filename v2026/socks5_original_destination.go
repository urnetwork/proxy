package proxy

import (
	"net/netip"
)

// The destination of a forwarded connection before the forward rewrote it. A
// port-forwarding front such as warp's per-port dnat delivers a connection to
// an internal address and port, and the socket sees only those; the client
// reached the front's address and port. On linux, netfilter conntrack keeps
// the original (socks5_original_destination_linux.go).

// Reads a sockaddr_in as the kernel writes it: the family, then the port and
// the address in network order. False when the address is unspecified or the
// port is 0.
func socksSockaddrInet4AddrPort(sockaddr []byte) (netip.AddrPort, bool) {
	if len(sockaddr) < 8 {
		return netip.AddrPort{}, false
	}
	port := uint16(sockaddr[2])<<8 | uint16(sockaddr[3])
	addr := netip.AddrFrom4([4]byte(sockaddr[4:8]))
	if addr.IsUnspecified() || port == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, port), true
}

// Reads a sockaddr_in6 as the kernel writes it: the family, then the port in
// network order, the flow info, and the address. False when the address is
// unspecified or the port is 0.
func socksSockaddrInet6AddrPort(sockaddr []byte) (netip.AddrPort, bool) {
	if len(sockaddr) < 24 {
		return netip.AddrPort{}, false
	}
	port := uint16(sockaddr[2])<<8 | uint16(sockaddr[3])
	addr := netip.AddrFrom16([16]byte(sockaddr[8:24])).Unmap()
	if addr.IsUnspecified() || port == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, port), true
}
