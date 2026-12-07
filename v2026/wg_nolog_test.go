package proxy

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// a peer as the WireGuard device formats one: its abbreviated public key
type wgNologTestPeer struct{}

func (wgNologTestPeer) String() string {
	return "peer(AbCd…WxYz)"
}

// The device's log reaches the embedder's logger with every peer, endpoint,
// key and error replaced, whatever logger the embedder passes: those name the
// client (owner 2026-12-01: no logs, full stop). Each line's text and numbers
// stay.
func TestWgDeviceLoggerRedactsPeersAndEndpoints(t *testing.T) {
	log := &formattedLogger{}
	deviceLog := newWgDeviceLogger(log)

	deviceLog.Verbosef("%v - Received handshake initiation", wgNologTestPeer{})
	deviceLog.Verbosef("Receiving cookie response from %s", "203.0.113.5:51820")
	deviceLog.Verbosef("%s - Handshake did not complete after %d seconds, retrying (try %d)", wgNologTestPeer{}, 5, 2)
	deviceLog.Verbosef("%v - Retrying handshake because we stopped hearing back after %v", wgNologTestPeer{}, 15*time.Second)
	deviceLog.Errorf("%v - Failed to send handshake initiation: %v", wgNologTestPeer{}, errors.New("write udp 0.0.0.0:51820->203.0.113.5:51820: sendmsg: no route to host"))
	deviceLog.Errorf("Could not create on-demand peer %x…: %v", []byte{0xab, 0xcd, 0xef, 0x01}, errors.New("invalid allowed ip 10.1.2.3/32"))

	lines := log.all()
	want := []string{
		"[wg][redacted] - Received handshake initiation",
		"[wg]Receiving cookie response from [redacted]",
		"[wg][redacted] - Handshake did not complete after 5 seconds, retrying (try 2)",
		"[wg][redacted] - Retrying handshake because we stopped hearing back after 15s",
		"[wg][redacted] - Failed to send handshake initiation: [redacted]",
		"[wg]Could not create on-demand peer [redacted]…: [redacted]",
	}
	if len(lines) != len(want) {
		t.Fatalf("lines = %q, want %q", lines, want)
	}
	for i, line := range lines {
		if line != want[i] {
			t.Errorf("line %d = %q, want %q", i, line, want[i])
		}
		for _, identity := range []string{"AbCd", "203.0.113.5", "abcdef01", "10.1.2.3"} {
			if strings.Contains(line, identity) {
				t.Errorf("line %q holds %q", line, identity)
			}
		}
	}
}

// The errors of a WireGuard operation name its kind and never the client: not
// the tunnel address, and not an endpoint or allowed ip the device's own
// error quotes (owner 2026-12-01: no logs, full stop).
func TestWgClientErrorsNameNoPeer(t *testing.T) {
	_, publicKey, err := WgGenKeyPairStrings()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	tun := func() (WgTun, error) { return newRecordingWgTun(), nil }
	invalidClients := map[netip.Addr]*WgClient{
		// the map key does not match ClientIpv4
		netip.MustParseAddr("10.0.0.2"): {
			PublicKey:  publicKey,
			ClientIpv4: netip.MustParseAddr("10.0.0.4"),
			Tun:        tun,
		},
		// the public key does not parse
		netip.MustParseAddr("10.0.0.5"): {
			PublicKey:  "not-a-valid-key",
			ClientIpv4: netip.MustParseAddr("10.0.0.5"),
			Tun:        tun,
		},
	}
	requireNoAddress := func(err error, kinds ...string) {
		t.Helper()
		if err == nil {
			t.Fatal("no error")
		}
		for _, kind := range kinds {
			if !strings.Contains(err.Error(), kind) {
				t.Errorf("error %q does not name its kind %q", err, kind)
			}
		}
		for _, address := range []string{"10.0.0.2", "10.0.0.4", "10.0.0.5", "10.0.0.9", "203.0.113.5"} {
			if strings.Contains(err.Error(), address) {
				t.Errorf("error %q holds %s", err, address)
			}
		}
	}

	_, err = createPeerEntries(invalidClients)
	requireNoAddress(err, "client map key does not match the client ipv4", "parse public key")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wg := NewWgProxy(ctx, DefaultWgProxySettings())
	defer wg.Close()
	_, err = wg.AddClients(invalidClients)
	requireNoAddress(err, "client map key does not match the client ipv4", "parse public key")
	requireNoAddress(wg.InitiateHandshake(netip.MustParseAddr("10.0.0.9")), "no client for the address")
	_, err = wg.activateClientSlow(netip.MustParseAddr("10.0.0.9"))
	requireNoAddress(err, "No client found.")

	// a device error that quotes an endpoint stays reachable, and out of the text
	cause := errors.New("failed to set endpoint 203.0.113.5:51820: bad endpoint")
	clientErr := newWgClientError("seed clients: the device refused their endpoints", cause)
	requireNoAddress(clientErr, "seed clients: the device refused their endpoints")
	if !errors.Is(clientErr, cause) {
		t.Error("the cause is not reachable with errors.Is")
	}
	requireNoAddress(errors.Join(clientErr, newWgClientError("remove client: the device refused the removal", cause)), "the device refused")
}
