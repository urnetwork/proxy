//go:build linux

package proxy

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The ip6tables counterpart of SO_ORIGINAL_DST, at the ipv6 level
// (linux/netfilter_ipv6/ip6_tables.h), which x/sys/unix does not name.
const ip6tSoOriginalDst = 80

// The address and port the client connected to before a nat rewrote them, or
// false when the connection is not a tcp socket or conntrack has no entry for
// it. A connection that no rule rewrote reports its own local address.
func socksOriginalDestination(conn net.Conn) (netip.AddrPort, bool) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, false
	}
	localAddr, ok := tcpConn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, false
	}
	var originalAddrPort netip.AddrPort
	found := false
	controlErr := rawConn.Control(func(fd uintptr) {
		if localAddr.IP.To4() != nil {
			// the kernel writes a sockaddr_in into the 20 byte ipv6_mreq
			mreq, err := unix.GetsockoptIPv6Mreq(int(fd), unix.IPPROTO_IP, unix.SO_ORIGINAL_DST)
			if err != nil {
				return
			}
			originalAddrPort, found = socksSockaddrInet4AddrPort(mreq.Multiaddr[:])
			return
		}
		// the kernel writes a sockaddr_in6 into the 32 byte ip6_mtuinfo
		info, err := unix.GetsockoptIPv6MTUInfo(int(fd), unix.IPPROTO_IPV6, ip6tSoOriginalDst)
		if err != nil {
			return
		}
		sockaddr := unsafe.Slice((*byte)(unsafe.Pointer(&info.Addr)), unsafe.Sizeof(info.Addr))
		originalAddrPort, found = socksSockaddrInet6AddrPort(sockaddr)
	})
	if controlErr != nil || !found {
		return netip.AddrPort{}, false
	}
	return originalAddrPort, true
}
