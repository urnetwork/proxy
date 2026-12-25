package proxy

// The preshared key of a client (WgClient.PresharedKey): only a client device
// that holds the same secret completes a handshake with its peer. Real
// userspace devices on loopback, peers on demand as the hosted proxies run.

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A secret for one test client.
func newTestPresharedKey(t testing.TB) string {
	t.Helper()
	presharedKey, err := WgGenPresharedKeyString()
	if err != nil {
		t.Fatalf("generate preshared key: %v", err)
	}
	return presharedKey
}

// Sets the secret the client's own device holds for the server, or clears it.
func (self *onDemandClient) setPresharedKey(t testing.TB, server *onDemandServer, presharedKeyStr string) {
	t.Helper()
	// a zero key clears the peer's secret
	var presharedKey wgtypes.Key
	if presharedKeyStr != "" {
		var err error
		presharedKey, err = wgtypes.ParseKey(presharedKeyStr)
		if err != nil {
			t.Fatalf("parse preshared key: %v", err)
		}
	}
	config := wgtypes.Config{
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey:    server.publicKey,
				UpdateOnly:   true,
				PresharedKey: &presharedKey,
				Endpoint:     &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: server.port},
			},
		},
	}
	if err := self.device.IpcSet(&config); err != nil {
		t.Fatalf("set client preshared key: %v", err)
	}
}

// Sends packets from the client until its peer exists on the server, then
// asserts that the handshake never completes: no packet reaches the proxy tun
// and the peer keeps no completed handshake.
func (self *onDemandClient) requireNoHandshake(t *testing.T, server *onDemandServer, what string) {
	t.Helper()
	packet := udpIPv4Packet(self.ip, onDemandServerIp, []byte("refused"))
	self.tun.Outbound <- packet
	waitUntil(t, 5*time.Second, what+": the server to see the initiation", func() bool {
		return 0 < server.wg.PeerCount()
	})
	// the server has answered the initiation by now, or never will: a client
	// that could read the answer would finish and deliver its packet
	select {
	case got := <-self.proxyTun.sent:
		t.Fatalf("%s: a packet reached the proxy tun (%d bytes)", what, len(got))
	case <-time.After(1500 * time.Millisecond):
	}
	statuses, err := server.wg.PeerStatuses()
	if err != nil {
		t.Fatalf("%s: PeerStatuses: %v", what, err)
	}
	status := statuses[self.ip]
	if status == nil {
		t.Fatalf("%s: the client's peer is not on the device", what)
	}
	if !status.LastHandshake.IsZero() {
		t.Fatalf("%s: the handshake completed at %s", what, status.LastHandshake)
	}
	if !status.Preshared {
		t.Fatalf("%s: the peer does not report its preshared key", what)
	}
}

// With the same secret on both sides, traffic moves both ways and the peer
// reports that it has one.
func TestWgProxyPresharedKeyClientConnects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server := startOnDemandWgProxy(t, ctx, nil)
	client := newOnDemandClient(t, onDemandClientIp(2))
	presharedKey := newTestPresharedKey(t)
	wgClient := client.wgClient()
	wgClient.PresharedKey = presharedKey
	if _, err := server.wg.AddClients(map[netip.Addr]*WgClient{client.ip: wgClient}); err != nil {
		t.Fatalf("add clients: %v", err)
	}

	client.start(t, server)
	client.setPresharedKey(t, server, presharedKey)
	client.sendUp(t, udpIPv4Packet(client.ip, onDemandServerIp, []byte("up")))
	client.sendDown(t, udpIPv4Packet(onDemandServerIp, client.ip, []byte("down")))

	statuses, err := server.wg.PeerStatuses()
	if err != nil {
		t.Fatalf("PeerStatuses: %v", err)
	}
	status := statuses[client.ip]
	if status == nil || !status.Preshared || status.LastHandshake.IsZero() {
		t.Fatalf("status = %+v, want a completed handshake with a preshared key", status)
	}
}

// A client without the secret, then with another secret, never completes a
// handshake with a peer that has one. The right secret then connects the same
// device, so nothing but the secret kept it out.
func TestWgProxyPresharedKeyMissingOrWrongIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	server := startOnDemandWgProxy(t, ctx, nil)
	presharedKey := newTestPresharedKey(t)

	missing := newOnDemandClient(t, onDemandClientIp(2))
	missingWgClient := missing.wgClient()
	missingWgClient.PresharedKey = presharedKey
	if _, err := server.wg.AddClients(map[netip.Addr]*WgClient{missing.ip: missingWgClient}); err != nil {
		t.Fatalf("add clients: %v", err)
	}
	missing.start(t, server)
	missing.requireNoHandshake(t, server, "no secret")

	wrong := newOnDemandClient(t, onDemandClientIp(3))
	wrongWgClient := wrong.wgClient()
	wrongWgClient.PresharedKey = presharedKey
	if _, err := server.wg.AddClients(map[netip.Addr]*WgClient{wrong.ip: wrongWgClient}); err != nil {
		t.Fatalf("add clients: %v", err)
	}
	wrong.start(t, server)
	wrong.setPresharedKey(t, server, newTestPresharedKey(t))
	wrong.requireNoHandshake(t, server, "wrong secret")

	// drop the unfinished peer, as idle eviction does, so the next initiation
	// starts fresh
	server.wg.evictIdlePeers(0)
	wrong.setPresharedKey(t, server, presharedKey)
	packet := udpIPv4Packet(wrong.ip, onDemandServerIp, []byte("right"))
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case wrong.tun.Outbound <- packet:
		default:
		}
		connected := false
		select {
		case got := <-wrong.proxyTun.sent:
			// the packets queued while the secret was wrong come first
			connected = 0 < len(got)
		case <-time.After(250 * time.Millisecond):
		}
		if connected {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the right secret never connected the client")
		}
	}
}

// Clients with and without a secret live on one server: the one without still
// connects as before, next to one that has one.
func TestWgProxyClientWithoutPresharedKeyStillConnects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server := startOnDemandWgProxy(t, ctx, nil)

	withSecret := newOnDemandClient(t, onDemandClientIp(2))
	presharedKey := newTestPresharedKey(t)
	withSecretWgClient := withSecret.wgClient()
	withSecretWgClient.PresharedKey = presharedKey
	old := newOnDemandClient(t, onDemandClientIp(3))
	applied, err := server.wg.AddClients(map[netip.Addr]*WgClient{
		withSecret.ip: withSecretWgClient,
		old.ip:        old.wgClient(),
	})
	if err != nil || len(applied) != 2 {
		t.Fatalf("add clients applied %d, err = %v", len(applied), err)
	}

	if count := server.wg.PresharedClientCount(); count != 1 {
		t.Fatalf("PresharedClientCount = %d, want 1 of 2", count)
	}

	old.start(t, server)
	old.sendUp(t, udpIPv4Packet(old.ip, onDemandServerIp, []byte("old-up")))
	old.sendDown(t, udpIPv4Packet(onDemandServerIp, old.ip, []byte("old-down")))

	withSecret.start(t, server)
	withSecret.setPresharedKey(t, server, presharedKey)
	withSecret.sendUp(t, udpIPv4Packet(withSecret.ip, onDemandServerIp, []byte("new-up")))

	statuses, err := server.wg.PeerStatuses()
	if err != nil {
		t.Fatalf("PeerStatuses: %v", err)
	}
	if status := statuses[old.ip]; status == nil || status.Preshared || status.LastHandshake.IsZero() {
		t.Fatalf("old status = %+v, want a completed handshake without a preshared key", status)
	}
	if status := statuses[withSecret.ip]; status == nil || !status.Preshared || status.LastHandshake.IsZero() {
		t.Fatalf("new status = %+v, want a completed handshake with a preshared key", status)
	}
}

// The eager mode, where every client holds a device peer from the start,
// programs the secret too.
func TestWgProxyPresharedKeyEagerPeers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server := startOnDemandWgProxy(t, ctx, func(settings *WgProxySettings) {
		settings.PeersOnDemand = false
	})
	presharedKey := newTestPresharedKey(t)
	client := newOnDemandClient(t, onDemandClientIp(2))
	wgClient := client.wgClient()
	wgClient.PresharedKey = presharedKey
	if _, err := server.wg.AddClients(map[netip.Addr]*WgClient{client.ip: wgClient}); err != nil {
		t.Fatalf("add clients: %v", err)
	}
	client.start(t, server)
	client.requireNoHandshake(t, server, "eager, no secret")
}

// A secret that does not parse, or is all zero, which the protocol reads as no
// secret, refuses the client: it is never added without one. The other clients
// of the call are added.
func TestWgProxyUnusablePresharedKeyRefusesTheClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, onDemand := range []bool{true, false} {
		settings := DefaultWgProxySettings()
		settings.PeersOnDemand = onDemand
		settings.PeerEvictInterval = 0
		wg := NewWgProxy(ctx, settings)

		good := newOnDemandClient(t, onDemandClientIp(2))
		clients := map[netip.Addr]*WgClient{good.ip: good.wgClient()}
		badSecrets := []string{
			"not base64!",
			base64.StdEncoding.EncodeToString(make([]byte, 31)),
			base64.StdEncoding.EncodeToString(make([]byte, 32)),
		}
		for i, badSecret := range badSecrets {
			bad := newOnDemandClient(t, onDemandClientIp(3+i))
			badWgClient := bad.wgClient()
			badWgClient.PresharedKey = badSecret
			clients[bad.ip] = badWgClient
		}
		applied, err := wg.AddClients(clients)
		if err == nil {
			t.Errorf("onDemand=%t: an unusable secret raised no error", onDemand)
		} else {
			for _, badSecret := range badSecrets {
				if strings.Contains(err.Error(), badSecret) {
					t.Errorf("onDemand=%t: the error quotes the secret: %v", onDemand, err)
				}
			}
		}
		if len(applied) != 1 || applied[good.ip] == nil || wg.ClientCount() != 1 {
			t.Errorf("onDemand=%t: applied %d clients, registered %d, want only the good one", onDemand, len(applied), wg.ClientCount())
		}
		_ = wg.Close()
	}
}

// Detaching a client removes its peer and leaves its tun open for the client
// that replaces it; removing one closes the tun.
func TestWgProxyDetachClientsKeepsTheTun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, onDemand := range []bool{true, false} {
		settings := DefaultWgProxySettings()
		settings.PeersOnDemand = onDemand
		settings.PeerEvictInterval = 0
		wg := NewWgProxy(ctx, settings)

		// two clients of one proxy share its tun, as a proxy's old and new
		// configs do
		tun := &teardownWgTun{}
		addrs := addWgClients(t, wg, 2, func() (WgTun, error) { return tun, nil })
		oldAddr, newAddr := addrs[0], addrs[1]
		for _, addr := range addrs {
			if _, err := wg.activateClient(addr); err != nil {
				t.Fatalf("activateClient %s: %v", addr, err)
			}
		}

		if err := wg.DetachClients(time.Now().Add(time.Second), oldAddr); err != nil {
			t.Fatalf("DetachClients: %v", err)
		}
		if canceled := tun.canceled.Load(); canceled != 0 {
			t.Errorf("onDemand=%t: detaching canceled the shared tun", onDemand)
		}
		clients := wg.Clients()
		if _, ok := clients[oldAddr]; ok {
			t.Errorf("onDemand=%t: the detached client is still registered", onDemand)
		}
		if _, ok := clients[newAddr]; !ok {
			t.Errorf("onDemand=%t: the other client of the tun is gone", onDemand)
		}
		if activeTun, err := wg.activateClient(newAddr); err != nil || activeTun != WgTun(tun) {
			t.Errorf("onDemand=%t: the other client lost its tun (%v)", onDemand, err)
		}

		// the cutoff holds as for removal
		if err := wg.DetachClients(time.Now().Add(-time.Hour), newAddr); err != nil {
			t.Fatalf("DetachClients: %v", err)
		}
		if _, ok := wg.Clients()[newAddr]; !ok {
			t.Errorf("onDemand=%t: a client added after the cutoff was detached", onDemand)
		}

		if err := wg.RemoveClients(time.Now().Add(time.Second), newAddr); err != nil {
			t.Fatalf("RemoveClients: %v", err)
		}
		if canceled := tun.canceled.Load(); canceled != 1 {
			t.Errorf("onDemand=%t: removing canceled the tun %d times, want 1", onDemand, canceled)
		}
		_ = wg.Close()
	}
}

// A reader that replays fixed bytes, so a test can tell what a generator read.
type fixedRandReader struct {
	fill byte
	read int
}

func (self *fixedRandReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = self.fill
	}
	self.read += len(p)
	return len(p), nil
}

// The secret is 32 bytes read from crypto/rand and nothing else: with the
// source replaced, the secret is exactly what it gave.
func TestWgGenPresharedKeyStringReadsCryptoRand(t *testing.T) {
	previous := cryptorand.Reader
	reader := &fixedRandReader{fill: 0xa5}
	cryptorand.Reader = reader
	presharedKeyStr, err := WgGenPresharedKeyString()
	cryptorand.Reader = previous
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if reader.read != 32 {
		t.Fatalf("the generator read %d bytes from crypto/rand, want 32", reader.read)
	}
	presharedKey, err := base64.StdEncoding.DecodeString(presharedKeyStr)
	if err != nil || !bytes.Equal(presharedKey, bytes.Repeat([]byte{0xa5}, 32)) {
		t.Fatalf("the secret is not the bytes crypto/rand gave (%v)", err)
	}

	// and from the real source, two secrets differ and parse as wg keys
	first, second := newTestPresharedKey(t), newTestPresharedKey(t)
	if first == second {
		t.Fatal("two secrets are the same")
	}
	for _, presharedKeyStr := range []string{first, second} {
		if _, err := wgtypes.ParseKey(presharedKeyStr); err != nil {
			t.Fatalf("the secret does not parse as a wg key: %v", err)
		}
	}
}
