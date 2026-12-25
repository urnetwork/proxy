package proxy

// An end that comes while an established session's latest key is in its
// handshake: the tunnel's first open finding the proxy gone lands between
// establish and the end of key 0's key method exchange, and a removal, a
// revocation or a replacement can land there or in a renegotiation. The
// session fixtures have no network connection; a key's TLS session is a TLS
// session over a pipe, whose client end reads the control strings the bridge
// sends on that key.

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// A session of the lifecycle fixture with key 0 in its handshake.
func ovpnEndTestSession(p *OpenVpnProxy, established bool) (*ovpnSession, *ovpnKeyState) {
	s := ovpnLifecycleTestSession(p, &OpenVpnClient{ProfileId: OpenVpnProfileId{1}, Transport: OpenVpnTransportUdp})
	s.lock.Lock()
	defer s.lock.Unlock()
	s.keyStates = map[byte]*ovpnKeyState{}
	s.established = established
	return s, s.newKeyState(0, time.Now())
}

// The server end stands in for a key's TLS session; the client end's reader
// gets what the bridge sends on it.
func ovpnEndTestTls(t *testing.T) (*tls.Conn, *ovpnControlStringReader) {
	t.Helper()
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	certificate, _, _, _, err := OpenVpnServerTrust(pki.caCertPem, pki.serverCertPem, pki.serverKeyPem, pki.serverKey.Pem())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pki.caCertPem) {
		t.Fatal("test CA not added")
	}
	serverEnd, clientEnd := net.Pipe()
	server := tls.Server(serverEnd, &tls.Config{
		Certificates:           []tls.Certificate{certificate},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	})
	client := tls.Client(clientEnd, &tls.Config{
		RootCAs:    roots,
		ServerName: OpenVpnServerName,
		MinVersion: tls.VersionTLS13,
	})
	handshake := make(chan error, 1)
	go func() { handshake <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-handshake; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	return server, &ovpnControlStringReader{r: client}
}

// Waits out the linger on the bubble's clock and checks the session is gone.
func ovpnEndTestClosesAfter(t *testing.T, p *OpenVpnProxy, s *ovpnSession, wait time.Duration) {
	t.Helper()
	time.Sleep(wait + p.settings.MaintenanceInterval)
	synctest.Wait()
	if s.ctx.Err() == nil || p.Stats().Sessions != 0 {
		t.Fatalf("session held past its end: %v, sessions=%d", s.ctx.Err(), p.Stats().Sessions)
	}
}

// The tunnel's first open finds the proxy gone after establish and before key
// 0 is done (TestOpenVpnClientGoneEndsSession met this in a few runs of twenty
// under -race): the client is told why once key 0 is done, and the session
// closes after the linger, instead of closing without a word.
func TestOpenVpnEndDuringHandshakeTellsTheClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		s, keyState := ovpnEndTestSession(p, true)
		server, client := ovpnEndTestTls(t)
		s.end("AUTH_FAILED,this proxy was removed", "client gone")
		synctest.Wait()
		if s.ctx.Err() != nil {
			t.Fatal("the session closed without telling the client why")
		}
		go keyState.setDone(server)
		message, err := client.next()
		if err != nil || message != "AUTH_FAILED,this proxy was removed" {
			t.Fatalf("the client read %q, %v", message, err)
		}
		ovpnEndTestClosesAfter(t, p, s, p.settings.EndLinger)
	})
}

// A second end during the handshake changes nothing: the client gets the first
// end's message, and the session closes for the first end's reason.
func TestOpenVpnEndDuringHandshakeKeepsTheFirstEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		s, keyState := ovpnEndTestSession(p, true)
		server, client := ovpnEndTestTls(t)
		s.end("AUTH_FAILED,this proxy was removed", "client gone")
		s.end("RESTART", "shutdown")
		synctest.Wait()
		if s.ctx.Err() != nil {
			t.Fatal("the session closed without telling the client why")
		}
		go keyState.setDone(server)
		message, err := client.next()
		if err != nil || message != "AUTH_FAILED,this proxy was removed" {
			t.Fatalf("the client read %q, %v", message, err)
		}
		s.lock.Lock()
		reason := s.endReason
		s.lock.Unlock()
		if reason != "client gone" {
			t.Fatalf("end reason = %q", reason)
		}
		ovpnEndTestClosesAfter(t, p, s, p.settings.EndLinger)
	})
}

// A renegotiation that the bridge refuses after an end came during it tells
// the client the end's message in place of the refusal, keeps the end's
// reason, and counts no refusal.
func TestOpenVpnEndDuringRenegotiationTakesThePlaceOfARefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		s, first := ovpnEndTestSession(p, true)
		firstServer, _ := ovpnEndTestTls(t)
		first.setDone(firstServer)
		s.lock.Lock()
		s.latestKeyId = 1
		s.newKeyState(1, time.Now())
		s.lock.Unlock()
		secondServer, secondClient := ovpnEndTestTls(t)
		s.end("AUTH_FAILED,this proxy was removed", "proxy removed")
		synctest.Wait()
		if s.ctx.Err() != nil {
			t.Fatal("the session closed without telling the client why")
		}
		refused := make(chan error, 1)
		go func() {
			refused <- s.refuse(secondServer, &ovpnRefusal{reason: "not authorized", metric: "authorize"})
		}()
		message, err := secondClient.next()
		if err != nil || message != "AUTH_FAILED,this proxy was removed" {
			t.Fatalf("the client read %q, %v", message, err)
		}
		s.lock.Lock()
		reason := s.endReason
		s.lock.Unlock()
		if reason != "proxy removed" {
			t.Fatalf("end reason = %q", reason)
		}
		ovpnEndTestClosesAfter(t, p, s, p.settings.EndLinger)
		var refusal *ovpnRefusal
		if err := <-refused; err == nil || errors.As(err, &refusal) {
			t.Fatalf("refuse returned %v", err)
		}
		if n := p.refusals["authorize"].Load(); n != 0 {
			t.Fatalf("authorize refusals = %d", n)
		}
	})
}

// Before establish nothing is held: an expiry or a removal during a first
// handshake closes the session at once, as TestOpenVpnOpeningSessionAdoptsProfileRefresh
// also asks, and the client gets no answer.
func TestOpenVpnEndBeforeEstablishClosesAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		s, _ := ovpnEndTestSession(p, false)
		s.end("AUTH_FAILED,this proxy was removed", "proxy removed")
		synctest.Wait()
		if s.ctx.Err() == nil || p.Stats().Sessions != 0 {
			t.Fatalf("after the end: %v, sessions=%d", s.ctx.Err(), p.Stats().Sessions)
		}
	})
}

// A held message does not outlive its session: a handshake that never
// finishes closes the session when the handshake would time out, as before,
// and a key done after that sends nothing.
func TestOpenVpnEndDuringHandshakeClosesAtTheHandshakeTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		s, keyState := ovpnEndTestSession(p, true)
		server, _ := ovpnEndTestTls(t)
		s.end("AUTH_FAILED,this proxy was removed", "client gone")
		synctest.Wait()
		if s.ctx.Err() != nil {
			t.Fatal("the session closed without telling the client why")
		}
		ovpnEndTestClosesAfter(t, p, s, p.settings.HandshakeTimeout)
		done := make(chan struct{})
		go func() {
			keyState.setDone(server)
			close(done)
		}()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("a key done after its session closed sent the held message")
		}
	})
}

// A handshake that fails closes the session at once, as before, and drops the
// held message.
func TestOpenVpnEndDuringHandshakeClosesWhenTheHandshakeFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		s, keyState := ovpnEndTestSession(p, true)
		server, _ := ovpnEndTestTls(t)
		s.end("AUTH_FAILED,this proxy was removed", "client gone")
		synctest.Wait()
		if s.ctx.Err() != nil {
			t.Fatal("the session closed without telling the client why")
		}
		// what runKeyState does when negotiateKey fails
		s.close("key 0: tls handshake: EOF")
		synctest.Wait()
		if s.ctx.Err() == nil || p.Stats().Sessions != 0 {
			t.Fatalf("after the failed handshake: %v, sessions=%d", s.ctx.Err(), p.Stats().Sessions)
		}
		done := make(chan struct{})
		go func() {
			keyState.setDone(server)
			close(done)
		}()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("a key done after its session closed sent the held message")
		}
	})
}

// An end during a renegotiation goes out on the new key once it is done, the
// key the client reads its control strings from, and not on the key before it.
func TestOpenVpnEndDuringRenegotiationTellsTheClientOnTheNewKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewOpenVpnProxyWithDefaults(t.Context())
		defer p.Close()
		s, first := ovpnEndTestSession(p, true)
		firstServer, firstClient := ovpnEndTestTls(t)
		first.setDone(firstServer)
		s.lock.Lock()
		s.latestKeyId = 1
		second := s.newKeyState(1, time.Now())
		s.lock.Unlock()
		secondServer, secondClient := ovpnEndTestTls(t)
		onFirst := make(chan string, 1)
		go func() {
			message, _ := firstClient.next()
			onFirst <- message
		}()
		s.end("HALT,another connection of this proxy replaced this one", "replaced")
		synctest.Wait()
		if s.ctx.Err() != nil {
			t.Fatal("the session closed without telling the client why")
		}
		go second.setDone(secondServer)
		message, err := secondClient.next()
		if err != nil || message != "HALT,another connection of this proxy replaced this one" {
			t.Fatalf("the client read %q, %v on the new key", message, err)
		}
		synctest.Wait()
		select {
		case message := <-onFirst:
			t.Fatalf("the key before got %q", message)
		default:
		}
		ovpnEndTestClosesAfter(t, p, s, p.settings.EndLinger)
	})
}
