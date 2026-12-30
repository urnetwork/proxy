package proxy

import (
	"bytes"
	"os"
	"testing"
)

// The fixtures were made by OpenVPN 2.7.9 for these tests only:
//
//	openvpn --genkey tls-crypt-v2-server tls-crypt-v2-server.pem
//	openvpn --tls-crypt-v2 tls-crypt-v2-server.pem \
//	    --genkey tls-crypt-v2-client tls-crypt-v2-client.pem \
//	    "$(printf '\x01urnetwork-test-metadata' | base64)"
//
// They protect nothing.
func TestOpenVpnTlsCryptV2UnwrapsOpenVpnClientKey(t *testing.T) {
	serverPem, err := os.ReadFile("testdata/openvpn/tls-crypt-v2-server.pem")
	if err != nil {
		t.Fatal(err)
	}
	clientPem, err := os.ReadFile("testdata/openvpn/tls-crypt-v2-client.pem")
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ParseOpenVpnTlsCryptV2ServerKeyPem(serverPem)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	kc, wkc, err := ParseOpenVpnTlsCryptV2ClientKeyPem(clientPem)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	unwrappedKc, metadata, err := serverKey.UnwrapClientKey(wkc)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if !bytes.Equal(unwrappedKc, kc) {
		t.Fatalf("unwrapped key differs from the client's")
	}
	// openvpn prefixes the user metadata with its type, 0x00
	want := append([]byte{OpenVpnTlsCryptV2MetadataTypeUser}, []byte("\x01urnetwork-test-metadata")...)
	if !bytes.Equal(metadata, want) {
		t.Fatalf("metadata = %q, want %q", metadata, want)
	}

	// wrapping the same key and metadata again gives openvpn's bytes: the
	// tag is a function of the key and the metadata
	rewrapped, err := serverKey.WrapClientKey(kc, metadata)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rewrapped, wkc) {
		t.Fatalf("rewrapped WKc differs from openvpn's")
	}

	// the server key round trips through PEM
	again, err := ParseOpenVpnTlsCryptV2ServerKeyPem(serverKey.Pem())
	if err != nil || again.raw != serverKey.raw {
		t.Fatalf("server key PEM round trip: %v", err)
	}
}

func TestOpenVpnTlsCryptV2RefusesTamperedWkc(t *testing.T) {
	serverKey, err := GenerateOpenVpnTlsCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := GenerateOpenVpnTlsCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	clientPem, err := serverKey.GenerateClientKeyPem([]byte{OpenVpnTlsCryptV2MetadataTypeUser, 1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	_, wkc, err := ParseOpenVpnTlsCryptV2ClientKeyPem(clientPem)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := serverKey.UnwrapClientKey(wkc); err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if _, _, err := otherKey.UnwrapClientKey(wkc); err == nil {
		t.Fatalf("another server key unwrapped the client key")
	}
	for i := range len(wkc) - 2 {
		tampered := bytes.Clone(wkc)
		tampered[i] ^= 0x01
		if _, _, err := serverKey.UnwrapClientKey(tampered); err == nil {
			t.Fatalf("a WKc with byte %d flipped unwrapped", i)
		}
	}
	if _, _, err := serverKey.UnwrapClientKey(wkc[:len(wkc)-3]); err == nil {
		t.Fatalf("a short WKc unwrapped")
	}
}

func TestOpenVpnTlsCryptWrapUnwrap(t *testing.T) {
	kc := make([]byte, OpenVpnTlsCryptV2ClientKeySize)
	for i := range kc {
		kc[i] = byte(i)
	}
	server, err := newOvpnTlsCryptKeys(kc, true)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newOvpnTlsCryptKeys(kc, false)
	if err != nil {
		t.Fatal(err)
	}
	h := ovpnTlsCryptHeader{
		header:    ovpnHeader(ovpnOpControlV1, 0),
		sessionId: ovpnSessionId{1, 2, 3, 4, 5, 6, 7, 8},
		packetId:  7,
		netTime:   1700000000,
	}
	cleartext := []byte("control payload")
	packet := client.wrap(h, cleartext)
	gotH, got, err := server.unwrap(packet)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if gotH != h || !bytes.Equal(got, cleartext) {
		t.Fatalf("unwrap = %+v %q", gotH, got)
	}
	// a packet the server sent itself does not authenticate as the client's
	if _, _, err := server.unwrap(server.wrap(h, cleartext)); err == nil {
		t.Fatalf("the server accepted its own direction's packet")
	}
	for i := range packet {
		tampered := bytes.Clone(packet)
		tampered[i] ^= 0x80
		if _, _, err := server.unwrap(tampered); err == nil {
			t.Fatalf("a packet with byte %d flipped unwrapped", i)
		}
	}
}
