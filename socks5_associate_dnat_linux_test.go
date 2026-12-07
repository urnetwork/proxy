//go:build linux

// UDP ASSOCIATE behind a real per-port dnat, the way warp forwards a block's
// ports on the proxy hosts: the listener sits at a private address that the
// client cannot reach, and only the forwarded port, tcp and udp alike, leads
// to it. It changes the host's iptables, so it runs only when asked
// (PROXY_DNAT_TEST=1), as root, in a disposable network namespace such as a
// container with NET_ADMIN:
//
//	GOOS=linux go test -c -o proxy.test .
//	docker run --rm --cap-add NET_ADMIN -v "$PWD:/t" alpine sh -c \
//	  'apk add -q iptables && PROXY_DNAT_TEST=1 /t/proxy.test -test.run Dnat -test.v'
package proxy

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

func TestAssociateBehindDnatLinux(t *testing.T) {
	if os.Getenv("PROXY_DNAT_TEST") != "1" {
		t.Skip("changes iptables: set PROXY_DNAT_TEST=1 in a disposable network namespace")
	}
	iptables := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("iptables", args...).CombinedOutput(); err != nil {
			t.Fatalf("iptables %v: %v: %s", args, err, output)
		}
	}
	freePort := func(addr string) int {
		t.Helper()
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}

	// the block's private address and internal port, and the public port the
	// client reaches
	privateAddr := netip.MustParseAddr("127.0.0.2")
	listener, err := net.Listen("tcp", net.JoinHostPort(privateAddr.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	internalPort := listener.Addr().(*net.TCPAddr).Port
	publicPort := freePort("127.0.0.1:0")
	forward := net.JoinHostPort(privateAddr.String(), strconv.Itoa(internalPort))
	for _, protocol := range []string{"tcp", "udp"} {
		iptables("-t", "nat", "-A", "OUTPUT", "-d", "127.0.0.1", "-p", protocol, "--dport", strconv.Itoa(publicPort), "-j", "DNAT", "--to-destination", forward)
	}
	// only forwarded traffic reaches the private address
	iptables("-A", "OUTPUT", "-d", privateAddr.String(), "-m", "conntrack", "--ctstate", "DNAT", "-j", "ACCEPT")
	iptables("-A", "OUTPUT", "-d", privateAddr.String(), "-j", "DROP")

	udpEcho := startUDPEcho(t)
	var cc connCounter
	s := &socksServer{settings: testSettings(), Dial: echoDial("", udpEcho, &cc), ValidUser: allowAll}
	listenerDone := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		<-listenerDone
	}()
	go func() {
		listenerDone <- s.serve(ctx, listener)
	}()

	publicAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(publicPort))
	tc := dialClient(t, publicAddr.String())
	defer tc.close()
	tc.negotiateUserPass("u", "p")
	bnd := tc.associate()
	if bnd.AddrPort() != publicAddr {
		t.Errorf("the reply names %s, want the address and port the client reached, %s", bnd.AddrPort(), publicAddr)
	}

	uc := udpClient(t)
	dst := &AddrSpec{IP: net.IPv4(192, 0, 2, 53).To4(), Port: 53}
	sendDatagram(t, uc, bnd, dst, []byte("through the forward"))
	if _, payload, err := recvDatagram(t, uc, 3*time.Second); err != nil || string(payload) != "through the forward" {
		t.Fatalf("no reply through the relay the reply named (%s): payload=%q err=%v", bnd, payload, err)
	}
}
