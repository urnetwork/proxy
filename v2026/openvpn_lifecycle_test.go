package proxy

// Profile and device state transitions on the bridge's maintenance clock.
// Session fixtures have no network connection.

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect/v2026"
)

// Adds a session with its original profile snapshot to the maintenance set.
func ovpnLifecycleTestSession(p *OpenVpnProxy, client *OpenVpnClient) *ovpnSession {
	p.AddClients(client)
	ctx, cancel := context.WithCancel(p.ctx)
	addr := netip.MustParseAddrPort("192.0.2.1:12345")
	transport := &ovpnUdpTransport{}
	transport.addr.Store(&addr)
	session := &ovpnSession{
		proxy: p, transport: transport, client: client, profileId: client.ProfileId,
		ctx: ctx, cancel: cancel, created: time.Now(),
	}
	session.lastReceiveNanos.Store(time.Now().UnixNano())
	session.lastSendNanos.Store(time.Now().UnixNano())
	p.stateLock.Lock()
	p.sessions[session] = struct{}{}
	p.stateLock.Unlock()
	return session
}

// A profile is selected only by the listener for its issued transport.
func TestOpenVpnProfileSelectsItsIssuedTransport(t *testing.T) {
	p := NewOpenVpnProxyWithDefaults(t.Context())
	defer p.Close()
	for _, transport := range []string{OpenVpnTransportUdp, OpenVpnTransportTcp} {
		client := &OpenVpnClient{ProfileId: OpenVpnProfileId{1}, Transport: transport}
		p.AddClients(client)
		for _, listener := range []string{OpenVpnTransportUdp, OpenVpnTransportTcp} {
			p.stateLock.RLock()
			selected := p.clientWithLock(client.ProfileId, listener, time.Now())
			p.stateLock.RUnlock()
			if (selected == client) != (listener == transport) {
				t.Fatalf("profile %q on listener %q: selected=%t", transport, listener, selected == client)
			}
		}
	}
}

// Refreshing the profile sets the live session's first expiry. An unrelated
// session stays up while the old profile runs through its remaining grace.
func TestOpenVpnSessionFollowsProfileExpiryRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		first := &OpenVpnClient{ProfileId: OpenVpnProfileId{1}, Transport: OpenVpnTransportUdp}
		s := ovpnLifecycleTestSession(p, first)
		other := ovpnLifecycleTestSession(p, &OpenVpnClient{ProfileId: OpenVpnProfileId{2}, Transport: OpenVpnTransportTcp})
		refresh := *first
		refresh.ExpireTime = time.Now().Add(2 * time.Second)
		p.AddClients(&refresh)
		time.Sleep(time.Second)
		synctest.Wait()
		if s.ctx.Err() != nil {
			t.Fatal("session lost its grace period")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if s.ctx.Err() == nil || other.ctx.Err() != nil || p.Stats().Sessions != 1 {
			t.Fatalf("after expiry: expired=%v, other=%v, sessions=%d", s.ctx.Err(), other.ctx.Err(), p.Stats().Sessions)
		}
	})
}

// An ordinary first packet whose profile is refreshed while its session is
// being registered. No packets leave the test transport.
type ovpnRefreshingTestTransport struct {
	beforeRegistration func()
}

// Reading the local fixture address marks the interval between the two reads.
func (self *ovpnRefreshingTestTransport) remote() netip.AddrPort {
	self.beforeRegistration()
	return netip.MustParseAddrPort("192.0.2.2:12345")
}

func (self *ovpnRefreshingTestTransport) send([]byte) error { return nil }
func (self *ovpnRefreshingTestTransport) isTcp() bool       { return false }
func (self *ovpnRefreshingTestTransport) close()            {}

// A session registering during a refresh adopts the new grace period too.
func TestOpenVpnOpeningSessionAdoptsProfileRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pki := newOvpnTestPki(t, OpenVpnProfileTls{})
		settings := DefaultOpenVpnProxySettings()
		settings.TlsCryptV2ServerKeys = []*OpenVpnTlsCryptV2ServerKey{pki.serverKey}
		p := NewOpenVpnProxy(t.Context(), settings)
		defer p.Close()
		profileId := OpenVpnProfileId{1}
		profile, err := pki.issuer.IssueProfile(profileId, "proxy.example", 1194, OpenVpnTransportUdp, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		client := &OpenVpnClient{ProfileId: profileId, Transport: OpenVpnTransportUdp, CertificateSha256: profile.CertificateSha256}
		p.AddClients(client)
		refresh := *client
		refresh.ExpireTime = time.Now().Add(time.Second)
		transport := &ovpnRefreshingTestTransport{beforeRegistration: func() { p.AddClients(&refresh) }}
		s, err := p.acceptReset(ovpnTestReset(t, profile, ovpnSessionId{1}), transport, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if s.ctx.Err() == nil {
			t.Fatal("session did not adopt the deadline published during registration")
		}
	})
}

// After the last message, the expiry that started shutdown must also allow
// the maintenance loop to collect the session at the end of its linger.
func TestOpenVpnExpiredSessionFinishesLinger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		s := ovpnLifecycleTestSession(p, &OpenVpnClient{
			ProfileId: OpenVpnProfileId{1}, Transport: OpenVpnTransportUdp, ExpireTime: time.Now(),
		})
		s.lock.Lock()
		s.ending = true
		s.endReason = "expired"
		s.closeAfter = time.Now().Add(time.Second)
		s.lock.Unlock()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if s.ctx.Err() == nil || p.Stats().Sessions != 0 {
			t.Fatalf("expired session held past linger: %v, sessions=%d", s.ctx.Err(), p.Stats().Sessions)
		}
	})
}

// Holds the device's address installation while another packet arrives.
type ovpnInstallingTestTun struct {
	*ovpnTestTun
	installing chan struct{}
	resume     chan struct{}
}

// Installation is complete only when the embedded device has the address.
func (self *ovpnInstallingTestTun) SetReceiveForAddress(addr netip.Addr, receive chan []byte) {
	if receive != nil {
		close(self.installing)
		<-self.resume
	}
	self.ovpnTestTun.SetReceiveForAddress(addr, receive)
}

// The first packet waits for its address to be registered and is flushed
// exactly once, even when the device has opened and registration is blocked.
func TestOpenVpnPacketWaitsForDeviceAttachment(t *testing.T) {
	// Start the process-wide message pool worker outside the clock bubble.
	connect.MessagePoolReturn(connect.MessagePoolGet(20))
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		tun := &ovpnInstallingTestTun{ovpnTestTun: newOvpnTestTun(), installing: make(chan struct{}), resume: make(chan struct{})}
		s := ovpnLifecycleTestSession(p, &OpenVpnClient{
			ProfileId: OpenVpnProfileId{1}, Transport: OpenVpnTransportUdp, ProxyKey: "test-proxy",
			Tun: func() (WgTun, error) { return tun, nil },
		})
		if _, err := s.establish(&ovpnPeerInfo{}, &ovpnDataKey{created: time.Now()}); err != nil {
			t.Fatal(err)
		}
		<-tun.installing
		packet := make([]byte, 20)
		packet[0] = 0x45
		copy(packet[12:16], s.tunnel.addr.AsSlice())
		copy(packet[16:20], netip.MustParseAddr("192.0.2.55").AsSlice())
		s.tunnel.fromClient(packet)
		before := len(tun.sentPackets())
		close(tun.resume)
		synctest.Wait()
		if after := len(tun.sentPackets()); before != 0 || after != 1 {
			t.Fatalf("packets sent before and after installing the tunnel address = %d, %d; want 0, 1", before, after)
		}
	})
}

// A slow open can finish after another session has claimed the same device,
// before the old session finishes processing its replacement notification.
func TestOpenVpnLateOpenPreservesCurrentAttachment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		tun := newOvpnTestTun()
		opening, resume := make(chan struct{}), make(chan struct{})
		first := ovpnLifecycleTestSession(p, &OpenVpnClient{
			ProfileId: OpenVpnProfileId{1}, Transport: OpenVpnTransportUdp, ProxyKey: "test-proxy",
			Tun: func() (WgTun, error) {
				close(opening)
				<-resume
				return tun, nil
			},
		})
		_, err := first.establish(&ovpnPeerInfo{}, &ovpnDataKey{created: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		<-opening
		next := ovpnLifecycleTestSession(p, &OpenVpnClient{
			ProfileId: OpenVpnProfileId{2}, Transport: OpenVpnTransportTcp, ProxyKey: first.client.ProxyKey,
			Tun: func() (WgTun, error) { return tun, nil },
		})
		// Hold the old session in the interval between ownership changing and
		// sessionEstablished delivering its end notification.
		p.stateLock.Lock()
		p.proxySessions[next.client.ProxyKey] = next
		p.stateLock.Unlock()
		if _, err := next.establish(&ovpnPeerInfo{}, &ovpnDataKey{created: time.Now()}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		close(resume)
		synctest.Wait()
		if tun.receive != next.tunnel.receive {
			t.Error("the old open replaced the current session's return channel")
		}
		first.close("replaced")
		synctest.Wait()
		if tun.receive != next.tunnel.receive {
			t.Fatal("releasing the old tunnel detached the current session")
		}
	})
}

// A handshake finishing after a profile refresh can claim its proxy only if
// the profile still exists. The currently connected profile stays attached.
func TestOpenVpnHandshakeClaimsOnlyACurrentProfile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		tun := newOvpnTestTun()
		current := ovpnLifecycleTestSession(p, &OpenVpnClient{
			ProfileId: OpenVpnProfileId{1}, Transport: OpenVpnTransportUdp, ProxyKey: "test-proxy",
			Tun: func() (WgTun, error) { return tun, nil },
		})
		if _, err := current.establish(&ovpnPeerInfo{}, &ovpnDataKey{created: time.Now()}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		pending := ovpnLifecycleTestSession(p, &OpenVpnClient{
			ProfileId: OpenVpnProfileId{2}, Transport: OpenVpnTransportTcp, ProxyKey: current.client.ProxyKey,
			Tun: current.client.Tun,
		})
		// The profile has left the registration map while the handshake's
		// end notification is still pending.
		p.stateLock.Lock()
		delete(p.clients, pending.profileId)
		p.stateLock.Unlock()
		_, err := pending.establish(&ovpnPeerInfo{}, &ovpnDataKey{created: time.Now()})
		if err == nil || current.ctx.Err() != nil || p.Stats().Replaced != 0 {
			t.Fatalf("handshake=%v, current session=%v, replaced=%d", err, current.ctx.Err(), p.Stats().Replaced)
		}
	})
}

// Reopening the same tunnel on another device releases the return channel
// held by the previous, inactive device.
func TestOpenVpnDeviceReopenReleasesPriorAttachment(t *testing.T) {
	connect.MessagePoolReturn(connect.MessagePoolGet(20))
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		first, next := newOvpnTestTun(), newOvpnTestTun()
		devices := make(chan WgTun, 2)
		devices <- first
		devices <- next
		s := ovpnLifecycleTestSession(p, &OpenVpnClient{
			ProfileId: OpenVpnProfileId{1}, Transport: OpenVpnTransportUdp, ProxyKey: "test-proxy",
			Tun: func() (WgTun, error) { return <-devices, nil },
		})
		if _, err := s.establish(&ovpnPeerInfo{}, &ovpnDataKey{created: time.Now()}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		first.inactive.Store(true)
		packet := make([]byte, 20)
		packet[0] = 0x45
		copy(packet[12:16], s.tunnel.addr.AsSlice())
		s.tunnel.fromClient(packet)
		synctest.Wait()
		if _, held := first.attached(); held {
			t.Fatal("inactive device still holds the receive channel")
		}
		if addr, held := next.attached(); !held || addr != s.tunnel.addr || len(next.sentPackets()) != 1 {
			t.Fatal("replacement device did not attach and receive the queued packet")
		}
	})
}

// Losing a listener releases the established UDP session's device while the
// host process keeps running.
func TestOpenVpnListenerLossReleasesSessionDevice(t *testing.T) {
	p := NewOpenVpnProxyWithDefaults(t.Context())
	defer p.Close()
	tun := &ovpnInstallingTestTun{ovpnTestTun: newOvpnTestTun(), installing: make(chan struct{}), resume: make(chan struct{})}
	close(tun.resume)
	s := ovpnLifecycleTestSession(p, &OpenVpnClient{
		ProfileId: OpenVpnProfileId{1}, Transport: OpenVpnTransportUdp, ProxyKey: "test-proxy",
		Tun: func() (WgTun, error) { return tun, nil },
	})
	if _, err := s.establish(&ovpnPeerInfo{}, &ovpnDataKey{created: time.Now()}); err != nil {
		t.Fatal(err)
	}
	<-tun.installing
	s.lock.Lock()
	tunnelDone := s.tunnel.done
	s.lock.Unlock()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	stopped := make(chan error, 1)
	go func() { stopped <- p.Serve([]*net.UDPConn{udp}, []net.Listener{tcp}) }()
	<-p.Ready()
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tunnelDone:
	case <-time.After(5 * time.Second):
		t.Fatal("losing the listener left the session's device attached")
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if _, attached := tun.attached(); attached {
		t.Fatal("the stopped session is still attached")
	}
}
