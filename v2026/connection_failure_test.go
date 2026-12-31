// A failure of this program while it serves one client stays that client's own: it
// is counted, the client's association or session ends, and the next one is served.
package proxy

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect/v2026"
)

// The dial of an association's first datagram fails by unwinding, on the goroutine
// that reads the association's datagrams.
func TestAssociateFailureStaysItsOwn(t *testing.T) {
	udpEcho := startUDPEcho(t)
	var cc connCounter
	echo := echoDial("", udpEcho, &cc)
	var failed atomic.Bool
	s := &socksServer{
		settings: testSettings(),
		Dial: func(ctx context.Context, req *Request, network string, addr string) (net.Conn, error) {
			if network == "udp" && failed.CompareAndSwap(false, true) {
				panic("the test's failure")
			}
			return echo(ctx, req, network, addr)
		},
		ValidUser: allowAll,
	}
	listenAddr, _ := startListenerServer(t, s)
	dst := &AddrSpec{IP: net.IPv4(9, 9, 9, 9).To4(), Port: 53}

	failing := dialClient(t, listenAddr.String())
	defer failing.close()
	failing.negotiateUserPass("u", "p")
	bnd := failing.associate()
	sendDatagram(t, udpClient(t), bnd, dst, []byte("first"))
	failing.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := failing.conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the failed association's connection read %v, want its end", err)
	}
	if failures := s.Stats().Snapshot().ServeFailures; failures != 1 {
		t.Fatalf("%d failures, want one", failures)
	}

	next := dialClient(t, listenAddr.String())
	defer next.close()
	next.negotiateUserPass("u", "p")
	bnd = next.associate()
	uc := udpClient(t)
	sendDatagram(t, uc, bnd, dst, []byte("next"))
	if _, payload, err := recvDatagram(t, uc, 30*time.Second); err != nil || string(payload) != "next" {
		t.Fatalf("the next association got %q, %v", payload, err)
	}
	if failures := s.Stats().Snapshot().ServeFailures; failures != 1 {
		t.Fatalf("%d failures, want one", failures)
	}
}

// Whether the bridge answers a new client. A busy machine may take longer over one
// answer than ovpnTestAnswered waits, so some clients try.
func ovpnTestAnswersNext(t *testing.T, bridge *ovpnTestBridge, profile *OpenVpnIssuedProfile) bool {
	t.Helper()
	for i := range byte(8) {
		if ovpnTestAnswered(t, bridge.udpPort, ovpnTestReset(t, profile, ovpnSessionId{0xf0, i})) {
			return true
		}
	}
	return false
}

// One udp loop reads every client's packets. A packet whose handling fails ends its
// own session, and the loop answers the next client.
func TestOpenVpnPacketFailureEndsItsSessionAlone(t *testing.T) {
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
	profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-failure", newOvpnTestTun())
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bridge.udpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// a session without its keys: its first control packet fails
	ctx, cancel := context.WithCancel(bridge.proxy.ctx)
	defer cancel()
	addr := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	transport := &ovpnUdpTransport{}
	transport.addr.Store(&addr)
	session := &ovpnSession{
		proxy: bridge.proxy, transport: transport, ctx: ctx, cancel: cancel,
		client: &OpenVpnClient{}, keyStates: map[byte]*ovpnKeyState{},
	}
	func() {
		bridge.proxy.stateLock.Lock()
		defer bridge.proxy.stateLock.Unlock()
		bridge.proxy.udpSessions[addr] = session
	}()
	packet := make([]byte, 64)
	packet[0] = ovpnHeader(ovpnOpControlV1, 0)
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	select {
	case <-session.ctx.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("the failed packet's session was not ended")
	}
	if bridge.proxy.ctx.Err() != nil {
		t.Fatal("one packet's failure ended the bridge")
	}
	if !ovpnTestAnswersNext(t, bridge, profile) {
		t.Fatal("the next client got no answer")
	}
	if failures := bridge.proxy.Stats().Failures; failures != 1 {
		t.Fatalf("%d failures, want one", failures)
	}
}

// A failure while a session's lock is held gives the lock back: the session closes,
// its next packet costs the loop nothing, and the next client is answered.
func TestOpenVpnFailureLeavesNoSessionLocked(t *testing.T) {
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	for _, c := range []struct {
		name string
		fail func(session *ovpnSession)
	}{
		// a session established without its data key
		{name: "establish", fail: func(session *ovpnSession) {
			_, _ = session.establish(&ovpnPeerInfo{}, nil)
		}},
		// one ended while a key is without its connection
		{name: "end", fail: func(session *ovpnSession) {
			func() {
				session.lock.Lock()
				defer session.lock.Unlock()
				session.keyStates[7] = &ovpnKeyState{session: session, keyId: 7, created: time.Now()}
			}()
			session.end("", "removed")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
			profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-failure", newOvpnTestTun())
			conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bridge.udpPort})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			reset := ovpnTestReset(t, profile, ovpnSessionId{1})
			if _, err := conn.Write(reset); err != nil {
				t.Fatal(err)
			}
			conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			if _, err := conn.Read(make([]byte, 2048)); err != nil {
				t.Fatalf("the session's reset was not answered: %v", err)
			}
			sessions := bridge.proxy.sessionList()
			if len(sessions) != 1 {
				t.Fatalf("%d sessions, want one", len(sessions))
			}
			session := sessions[0]

			failed := make(chan struct{})
			go func() {
				defer close(failed)
				connect.HandleError(func() { c.fail(session) }, session.fail)
			}()
			select {
			case <-failed:
			case <-time.After(10 * time.Second):
				// for the bridge's close
				session.lock.Unlock()
				t.Fatal("the failure left its session locked")
			}
			if !session.isClosed() || session.ctx.Err() == nil {
				t.Fatal("the failed session was not ended")
			}
			if failures := bridge.proxy.Stats().Failures; failures != 1 {
				t.Fatalf("%d failures, want one", failures)
			}
			if _, err := conn.Write(reset); err != nil {
				t.Fatal(err)
			}
			if !ovpnTestAnswersNext(t, bridge, profile) {
				t.Fatal("the next client got no answer")
			}
			for deadline := time.Now().Add(30 * time.Second); slices.Contains(bridge.proxy.sessionList(), session); {
				if deadline.Before(time.Now()) {
					t.Fatal("the bridge still holds the failed session")
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

// The first key is read under its session's lock, as every other read of the keys: a
// key set while the lock is held is the one that runs.
func TestOpenVpnFirstKeyIsReadUnderItsSessionsLock(t *testing.T) {
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
	ctx, cancel := context.WithCancel(bridge.proxy.ctx)
	// an ended session, whose key ends in its handshake
	cancel()
	transport := &ovpnUdpTransport{}
	addr := netip.MustParseAddrPort("192.0.2.7:1194")
	transport.addr.Store(&addr)
	session := &ovpnSession{
		proxy: bridge.proxy, transport: transport, ctx: ctx, cancel: cancel,
		client: &OpenVpnClient{}, keyStates: map[byte]*ovpnKeyState{},
	}
	started := make(chan struct{})
	func() {
		session.lock.Lock()
		defer session.lock.Unlock()
		go func() {
			defer close(started)
			session.start()
		}()
		// a key read now is none, and running it is a counted failure
		for range 200 {
			if bridge.proxy.Stats().Failures != 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		session.newKeyState(0, time.Now())
	}()
	<-started
	for deadline := time.Now().Add(30 * time.Second); !session.isClosed(); {
		if deadline.Before(time.Now()) {
			t.Fatal("the ended session's key did not end")
		}
		time.Sleep(time.Millisecond)
	}
	if failures := bridge.proxy.Stats().Failures; failures != 0 {
		t.Fatalf("%d failures: the first key was read without its session's lock", failures)
	}
}

// A key negotiated inside a session fails on a goroutine of its own, as the first
// key's does.
func TestOpenVpnKeyFailureEndsItsSessionAlone(t *testing.T) {
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
	ctx, cancel := context.WithCancel(bridge.proxy.ctx)
	defer cancel()
	transport := &ovpnUdpTransport{}
	addr := netip.MustParseAddrPort("192.0.2.7:1194")
	transport.addr.Store(&addr)
	// a session without its context: the key fails before its handshake
	session := &ovpnSession{
		proxy: bridge.proxy, transport: transport, cancel: cancel,
		client: &OpenVpnClient{}, keyStates: map[byte]*ovpnKeyState{},
	}
	keyState := session.newKeyState(1, time.Now())
	done := make(chan struct{})
	bridge.proxy.workers.Go(func() {
		defer close(done)
		session.runKeyStateAlone(keyState)
	})
	<-done
	if ctx.Err() == nil || !session.isClosed() {
		t.Fatal("the failed key's session was not ended")
	}
	if bridge.proxy.ctx.Err() != nil {
		t.Fatal("one key's failure ended the bridge")
	}
	if failures := bridge.proxy.Stats().Failures; failures != 1 {
		t.Fatalf("%d failures, want one", failures)
	}
}
