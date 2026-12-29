// UDP ASSOCIATE behind a port-forwarding front. On the proxy hosts warp's
// per-port dnat forwards only a block's own ports, tcp and udp alike, to the
// block's private address, and the router opens only those. A relay at an
// ephemeral port of the private address, named in the reply, is unreachable:
// the shared relay serves every association at the listener's own port, and
// the reply names the address and port the client reached.
package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Serves s on a listener of its own, as ListenAndServe does, and returns its
// address and a stop that joins the serving scope. It returns once the server
// answers on the listener, so the shared relay's port is bound by then.
func startListenerServer(t *testing.T, s *socksServer) (*net.TCPAddr, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- s.serve(ctx, ln)
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the serving scope did not return after cancel")
		}
	}
	t.Cleanup(stop)
	awaitServing(t, ln.Addr().String())
	return ln.Addr().(*net.TCPAddr), stop
}

// Waits until the server at addr answers a method selection. serve binds the
// shared relay before it accepts, so the relay's port is bound by then; a
// datagram sent to the port earlier finds no socket, and the kernel drops it
// uncounted. A tcp connect alone proves nothing, since the kernel completes
// it from the backlog before an accept. The connection ends without a
// request, so it opens no association.
func awaitServing(t *testing.T, addr string) {
	t.Helper()
	tc := dialClient(t, addr)
	defer tc.close()
	tc.mustWrite([]byte{socksVersion, 2, methodNoAuth, methodUserPass})
	if _, err := io.ReadFull(tc.conn, make([]byte, 2)); err != nil {
		t.Fatalf("the server did not answer on its listener: %v", err)
	}
}

// The reply names the listener's own port, which a front forwards for udp as
// for tcp, and the relay answers there. Before the shared relay the reply
// named an ephemeral port that no front forwards.
func TestAssociateRelayIsTheListenersPort(t *testing.T) {
	udpEcho := startUDPEcho(t)
	var cc connCounter
	s := &socksServer{settings: testSettings(), Dial: echoDial("", udpEcho, &cc), ValidUser: allowAll}
	listenAddr, _ := startListenerServer(t, s)

	tc := dialClient(t, listenAddr.String())
	defer tc.close()
	tc.negotiateUserPass("u", "p")
	bnd := tc.associate()
	if bnd.Port != listenAddr.Port {
		t.Fatalf("the reply names relay port %d, want the listener's port %d", bnd.Port, listenAddr.Port)
	}
	if !bnd.IP.Equal(listenAddr.IP) {
		t.Fatalf("the reply names relay address %s, want the listener's address %s", bnd.IP, listenAddr.IP)
	}

	// the datagrams go to the listener's address and port, where a front's
	// forward of the listener's port would deliver them
	uc := udpClient(t)
	dst := &AddrSpec{IP: net.IPv4(192, 0, 2, 53).To4(), Port: 53}
	sendDatagram(t, uc, &net.UDPAddr{IP: listenAddr.IP, Port: listenAddr.Port}, dst, []byte("hello"))
	gotDst, payload, err := recvDatagram(t, uc, 2*time.Second)
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if string(payload) != "hello" || !gotDst.IP.Equal(dst.IP) || gotDst.Port != dst.Port {
		t.Fatalf("reply %q from %+v, want hello from %+v", payload, gotDst, dst)
	}
}

// Behind a nat the connection's local address is the forward's private
// target. The reply names the address and port the client reached instead.
func TestAssociateNamesTheAddressTheClientReached(t *testing.T) {
	udpEcho := startUDPEcho(t)
	var cc connCounter
	reachedAddrPort := netip.MustParseAddrPort("203.0.113.7:2080")
	s := &socksServer{settings: testSettings(), Dial: echoDial("", udpEcho, &cc), ValidUser: allowAll}
	s.originalDestinationForTest = func(net.Conn) (netip.AddrPort, bool) {
		return reachedAddrPort, true
	}
	listenAddr, _ := startListenerServer(t, s)

	tc := dialClient(t, listenAddr.String())
	defer tc.close()
	tc.negotiateUserPass("u", "p")
	bnd := tc.associate()
	if bnd.AddrPort() != reachedAddrPort {
		t.Fatalf("the reply names %s, want the reached %s", bnd.AddrPort(), reachedAddrPort)
	}

	// the forward of the reached port lands on the listener's port
	uc := udpClient(t)
	dst := &AddrSpec{IP: net.IPv4(192, 0, 2, 53).To4(), Port: 53}
	sendDatagram(t, uc, &net.UDPAddr{IP: listenAddr.IP, Port: listenAddr.Port}, dst, []byte("forwarded"))
	if _, payload, err := recvDatagram(t, uc, 2*time.Second); err != nil || string(payload) != "forwarded" {
		t.Fatalf("payload=%q err=%v", payload, err)
	}
}

// Without a listener, an association binds its own port, and the reply still
// names the address the client reached.
func TestAssociateOwnPortNamesTheAddressTheClientReached(t *testing.T) {
	udpEcho := startUDPEcho(t)
	var cc connCounter
	s := &socksServer{settings: testSettings(), Dial: echoDial("", udpEcho, &cc), ValidUser: allowAll}
	s.originalDestinationForTest = func(net.Conn) (netip.AddrPort, bool) {
		return netip.MustParseAddrPort("203.0.113.7:2080"), true
	}
	addr, stop := startServer(t, s)
	defer stop()

	tc := dialClient(t, addr)
	defer tc.close()
	tc.negotiateUserPass("u", "p")
	bnd := tc.associate()
	if bnd.AddrPort().Addr() != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("the reply names %s, want the reached address", bnd.AddrPort())
	}
}

// A client behind nat names its local port in the request; its datagrams
// arrive from the port its nat chose. Before, a named port the first datagram
// did not match refused every datagram of the association.
func TestAssociateAcceptsANattedSourcePort(t *testing.T) {
	udpEcho := startUDPEcho(t)
	var cc connCounter
	s := &socksServer{settings: testSettings(), Dial: echoDial("", udpEcho, &cc), ValidUser: allowAll}
	addr, stop := startServer(t, s)
	defer stop()

	uc := udpClient(t)
	// a port the datagrams do not come from: the client's port before its nat
	namedPort := uc.LocalAddr().(*net.UDPAddr).Port + 1
	if 0xffff < namedPort {
		namedPort = 1024
	}

	tc := dialClient(t, addr)
	defer tc.close()
	tc.negotiateUserPass("u", "p")
	rep, bnd := tc.request(cmdAssociate, &AddrSpec{IP: net.IPv4(192, 168, 1, 20).To4(), Port: namedPort})
	if rep != repSuccess {
		t.Fatalf("associate reply = %#x", rep)
	}
	tc.conn.SetDeadline(time.Time{})

	dst := &AddrSpec{IP: net.IPv4(192, 0, 2, 53).To4(), Port: 53}
	sendDatagram(t, uc, &net.UDPAddr{IP: bnd.IP, Port: bnd.Port}, dst, []byte("natted"))
	if _, payload, err := recvDatagram(t, uc, 2*time.Second); err != nil || string(payload) != "natted" {
		t.Fatalf("a datagram from the client's natted port was refused: payload=%q err=%v", payload, err)
	}
}

// The same through the shared relay.
func TestAssociateSharedRelayAcceptsANattedSourcePort(t *testing.T) {
	udpEcho := startUDPEcho(t)
	var cc connCounter
	s := &socksServer{settings: testSettings(), Dial: echoDial("", udpEcho, &cc), ValidUser: allowAll}
	listenAddr, _ := startListenerServer(t, s)

	uc := udpClient(t)
	namedPort := uc.LocalAddr().(*net.UDPAddr).Port + 1
	if 0xffff < namedPort {
		namedPort = 1024
	}
	tc := dialClient(t, listenAddr.String())
	defer tc.close()
	tc.negotiateUserPass("u", "p")
	rep, bnd := tc.request(cmdAssociate, &AddrSpec{IP: net.IPv4(192, 168, 1, 20).To4(), Port: namedPort})
	if rep != repSuccess {
		t.Fatalf("associate reply = %#x", rep)
	}
	tc.conn.SetDeadline(time.Time{})

	dst := &AddrSpec{IP: net.IPv4(192, 0, 2, 53).To4(), Port: 53}
	sendDatagram(t, uc, &net.UDPAddr{IP: bnd.IP, Port: bnd.Port}, dst, []byte("natted"))
	if _, payload, err := recvDatagram(t, uc, 2*time.Second); err != nil || string(payload) != "natted" {
		t.Fatalf("payload=%q err=%v", payload, err)
	}
}

// Two associations from one address share the relay port. Each client's first
// datagram pins the oldest waiting association, and from then on each source
// reaches only its own association; one association ending leaves the other
// relaying.
func TestAssociateSharedRelayKeepsEachSourceToItsAssociation(t *testing.T) {
	udpEcho := startUDPEcho(t)
	var cc connCounter
	s := &socksServer{settings: testSettings(), Dial: echoDial("", udpEcho, &cc), ValidUser: allowAll}
	listenAddr, _ := startListenerServer(t, s)
	relayAddr := &net.UDPAddr{IP: listenAddr.IP, Port: listenAddr.Port}

	tcA := dialClient(t, listenAddr.String())
	defer tcA.close()
	tcA.negotiateUserPass("u", "p")
	tcA.associate()
	tcB := dialClient(t, listenAddr.String())
	defer tcB.close()
	tcB.negotiateUserPass("u", "p")
	tcB.associate()

	ucA := udpClient(t)
	ucB := udpClient(t)
	dst := &AddrSpec{IP: net.IPv4(192, 0, 2, 53).To4(), Port: 53}
	for i := 0; i < 3; i += 1 {
		sendDatagram(t, ucA, relayAddr, dst, []byte("a"))
		if _, payload, err := recvDatagram(t, ucA, 2*time.Second); err != nil || string(payload) != "a" {
			t.Fatalf("client a: payload=%q err=%v", payload, err)
		}
		sendDatagram(t, ucB, relayAddr, dst, []byte("b"))
		if _, payload, err := recvDatagram(t, ucB, 2*time.Second); err != nil || string(payload) != "b" {
			t.Fatalf("client b: payload=%q err=%v", payload, err)
		}
	}

	// the first association ends with its control connection
	tcA.close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if s.Stats().Snapshot().AssociateFlowsOpened == 2 && cc.live() <= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the first association did not end: live egress %d", cc.live())
		}
		time.Sleep(10 * time.Millisecond)
	}
	foreignBefore := s.Stats().Snapshot().AssociateForeignDatagrams
	sendDatagram(t, ucA, relayAddr, dst, []byte("a"))
	ucA.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, _, _, err := parseAndRead(ucA); err == nil {
		t.Fatal("a source whose association ended was still relayed")
	}
	if s.Stats().Snapshot().AssociateForeignDatagrams == foreignBefore {
		t.Error("the datagram of an ended association was not counted as foreign")
	}
	sendDatagram(t, ucB, relayAddr, dst, []byte("b"))
	if _, payload, err := recvDatagram(t, ucB, 2*time.Second); err != nil || string(payload) != "b" {
		t.Fatalf("client b after a ended: payload=%q err=%v", payload, err)
	}
}

// The relay's routing: a pinned source keeps its association; a new source
// pins the oldest waiting association of its address, one that named its port
// first; a source of an address no association expects reaches none.
func TestAssociationRelayRoutesBySource(t *testing.T) {
	relay := &socksAssociationRelay{
		settings:                DefaultSocksProxySettings(),
		stats:                   &SocksStats{},
		sourceAssociations:      map[netip.AddrPort]*socksRelayAssociation{},
		waitingAddrAssociations: map[netip.Addr][]*socksRelayAssociation{},
	}
	clientAddr := netip.MustParseAddr("198.51.100.7")
	older := relay.open(clientAddr, 0)
	namedPort := relay.open(clientAddr, 40000)
	newest := relay.open(clientAddr, 0)
	otherAddr := relay.open(netip.MustParseAddr("198.51.100.8"), 0)

	route := func(source string) *socksRelayAssociation {
		relay.stateLock.Lock()
		defer relay.stateLock.Unlock()
		return relay.routeWithLock(netip.MustParseAddrPort(source))
	}
	if got := route("198.51.100.7:40000"); got != namedPort {
		t.Fatal("the source of the named port did not pin the association that named it")
	}
	if got := route("198.51.100.7:50000"); got != older {
		t.Fatal("a new source did not pin the oldest waiting association of its address")
	}
	if got := route("198.51.100.7:40000"); got != namedPort {
		t.Fatal("a pinned source moved")
	}
	if got := route("198.51.100.7:50001"); got != newest {
		t.Fatal("the next new source did not pin the next waiting association")
	}
	if got := route("198.51.100.7:50002"); got != nil {
		t.Fatal("a source of an address with no waiting association reached one")
	}
	if got := route("203.0.113.9:50000"); got != nil {
		t.Fatal("a source of an unexpected address reached an association")
	}

	// an association that ends before its first datagram leaves the waiting list
	otherAddr.Close()
	if got := route("198.51.100.8:1234"); got != nil {
		t.Fatal("a closed waiting association was pinned")
	}
	// an association that ends releases its source
	older.Close()
	if got := route("198.51.100.7:50000"); got != nil {
		t.Fatal("the source of a closed association still routes")
	}
	if len(relay.sourceAssociations) != 2 || len(relay.waitingAddrAssociations) != 0 {
		t.Fatalf("the relay holds %d pinned and %d waiting addresses, want 2 and 0", len(relay.sourceAssociations), len(relay.waitingAddrAssociations))
	}
}

// A full association queue drops at the relay, counted, and never blocks the
// relay's reader.
func TestAssociationRelayQueueFullDropsWithoutWaiting(t *testing.T) {
	settings := DefaultSocksProxySettings()
	settings.AssociateQueueSize = 2
	relay := &socksAssociationRelay{
		settings:                settings,
		stats:                   &SocksStats{},
		sourceAssociations:      map[netip.AddrPort]*socksRelayAssociation{},
		waitingAddrAssociations: map[netip.Addr][]*socksRelayAssociation{},
	}
	association := relay.open(netip.MustParseAddr("198.51.100.7"), 0)
	pool := udpBufPool(settings.MaxDatagramSize)
	source := netip.MustParseAddrPort("198.51.100.7:40000")
	delivered := 0
	for i := 0; i < 5; i += 1 {
		bufferPointer := pool.Get().(*[]byte)
		copy(*bufferPointer, "x")
		if relay.deliver(socksRelayDatagram{bufferPointer: bufferPointer, byteCount: 1, source: source}) {
			delivered += 1
		} else {
			pool.Put(bufferPointer)
		}
	}
	if delivered != 2 {
		t.Fatalf("delivered %d datagrams into a queue of 2", delivered)
	}
	if drops := relay.stats.AssociateQueueDrops.Load(); drops != 3 {
		t.Fatalf("counted %d queue drops, want 3", drops)
	}

	buffer := make([]byte, socksMaxUdpReadLen(settings.MaxDatagramSize))
	n, from, err := association.ReadFromUDP(buffer)
	if err != nil || n != 1 || from.AddrPort() != source {
		t.Fatalf("read %d from %v: %v", n, from, err)
	}
	// closing returns the queued buffer and ends reads
	association.Close()
	if _, _, err := association.ReadFromUDP(buffer); err == nil {
		t.Fatal("a closed association still reads")
	}
	if _, err := association.WriteToUDP([]byte("x"), net.UDPAddrFromAddrPort(source)); err == nil {
		t.Fatal("a closed association still writes")
	}
}

// Datagrams a stranger sprays at the shared port are counted, never logged,
// and never reach an association.
func TestAssociateSharedRelayStrangersNeverLog(t *testing.T) {
	logger := &countingLogger{}
	udpEcho := startUDPEcho(t)
	var cc connCounter
	settings := testSettings()
	settings.MaxDatagramSize = 2048
	s := &socksServer{settings: settings, Log: logger, Dial: echoDial("", udpEcho, &cc), ValidUser: allowAll}
	listenAddr, _ := startListenerServer(t, s)
	relayAddr := &net.UDPAddr{IP: listenAddr.IP, Port: listenAddr.Port}

	stranger := udpClient(t)
	dst := &AddrSpec{IP: net.IPv4(192, 0, 2, 53).To4(), Port: 53}
	// one datagram at a time, each counted before the next, so no socket
	// buffer can drop one
	awaitCount := func(read func(SocksStatsSnapshot) uint64, want uint64) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for read(s.Stats().Snapshot()) < want {
			if time.Now().After(deadline) {
				t.Fatalf("stranger datagrams counted %+v, want %d", s.Stats().Snapshot(), want)
			}
			time.Sleep(time.Millisecond)
		}
	}
	for i := uint64(1); i <= 20; i += 1 {
		sendDatagram(t, stranger, relayAddr, dst, []byte("x"))
		awaitCount(func(stats SocksStatsSnapshot) uint64 { return stats.AssociateForeignDatagrams }, i)
		sendDatagram(t, stranger, relayAddr, dst, bytes.Repeat([]byte("A"), 4096))
		awaitCount(func(stats SocksStatsSnapshot) uint64 { return stats.AssociateOversizeDatagrams }, i)
	}
	if n := logger.count(); n != 0 {
		t.Fatalf("datagrams a stranger drives produced %d log line(s): %v", n, logger.all())
	}
	if cc.live() != 0 || s.Stats().Snapshot().AssociateFlowsOpened != 0 {
		t.Fatal("a stranger's datagram opened a flow")
	}
}

// A drain closes the listener while its associations keep relaying, so the
// shared relay stays until the serving scope ends, and then releases its port.
func TestAssociateSharedRelayOutlivesDrainAndEndsWithTheScope(t *testing.T) {
	udpEcho := startUDPEcho(t)
	var cc connCounter
	s := &socksServer{settings: testSettings(), Dial: echoDial("", udpEcho, &cc), ValidUser: allowAll}
	listenAddr, stop := startListenerServer(t, s)
	relayAddr := &net.UDPAddr{IP: listenAddr.IP, Port: listenAddr.Port}

	tc := dialClient(t, listenAddr.String())
	defer tc.close()
	tc.negotiateUserPass("u", "p")
	tc.associate()
	uc := udpClient(t)
	dst := &AddrSpec{IP: net.IPv4(192, 0, 2, 53).To4(), Port: 53}

	s.drain.Drain()
	sendDatagram(t, uc, relayAddr, dst, []byte("draining"))
	if _, payload, err := recvDatagram(t, uc, 2*time.Second); err != nil || string(payload) != "draining" {
		t.Fatalf("a draining association stopped relaying: payload=%q err=%v", payload, err)
	}

	stop()
	conn, err := net.ListenUDP("udp4", relayAddr)
	if err != nil {
		t.Fatalf("the ended scope still holds the relay port: %v", err)
	}
	conn.Close()
}

// The kernel's sockaddr_in and sockaddr_in6, port in network order.
func TestSockaddrOriginalDestinationParse(t *testing.T) {
	sockaddr4 := []byte{2, 0, 0x08, 0x20, 203, 0, 113, 7, 0, 0, 0, 0, 0, 0, 0, 0}
	if addrPort, ok := socksSockaddrInet4AddrPort(sockaddr4); !ok || addrPort != netip.MustParseAddrPort("203.0.113.7:2080") {
		t.Fatalf("sockaddr_in read %v %v", addrPort, ok)
	}
	if _, ok := socksSockaddrInet4AddrPort(make([]byte, 16)); ok {
		t.Fatal("an empty sockaddr_in read as a destination")
	}
	addr6 := netip.MustParseAddr("2001:db8::7").As16()
	sockaddr6 := append([]byte{10, 0, 0x08, 0x20, 0, 0, 0, 0}, addr6[:]...)
	sockaddr6 = append(sockaddr6, 0, 0, 0, 0)
	if addrPort, ok := socksSockaddrInet6AddrPort(sockaddr6); !ok || addrPort != netip.MustParseAddrPort("[2001:db8::7]:2080") {
		t.Fatalf("sockaddr_in6 read %v %v", addrPort, ok)
	}
	mapped := netip.MustParseAddr("::ffff:203.0.113.7").As16()
	sockaddr6Mapped := append([]byte{10, 0, 0x08, 0x20, 0, 0, 0, 0}, mapped[:]...)
	if addrPort, ok := socksSockaddrInet6AddrPort(sockaddr6Mapped); !ok || addrPort != netip.MustParseAddrPort("203.0.113.7:2080") {
		t.Fatalf("a mapped sockaddr_in6 read %v %v", addrPort, ok)
	}
}
