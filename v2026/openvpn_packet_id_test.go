package proxy

// OpenVPN numbers the packets of a key from 1. It drops an authentic packet
// with id 0 or, on the data channel, without a payload, and neither shows that
// the client is there. The session here has no network connection.

import (
	"encoding/binary"
	"testing"
	"time"
)

// A session accepted from a client's reset, with the client's control keys and
// a data key.
type ovpnPacketIdTest struct {
	proxy   *OpenVpnProxy
	session *ovpnSession
	control *ovpnTlsCryptKeys
	dataKey *ovpnDataKey
	profile *OpenVpnIssuedProfile
	started time.Time
}

func newOvpnPacketIdTest(t *testing.T) *ovpnPacketIdTest {
	t.Helper()
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	settings := DefaultOpenVpnProxySettings()
	settings.TlsCryptV2ServerKeys = []*OpenVpnTlsCryptV2ServerKey{pki.serverKey}
	p := NewOpenVpnProxy(t.Context(), settings)
	t.Cleanup(func() { p.Close() })
	started := time.Now()
	profileId := OpenVpnProfileId{1}
	profile, err := pki.issuer.IssueProfile(profileId, "proxy.example", 1194, OpenVpnTransportUdp, started)
	if err != nil {
		t.Fatal(err)
	}
	p.AddClients(&OpenVpnClient{ProfileId: profileId, Transport: OpenVpnTransportUdp, CertificateSha256: profile.CertificateSha256})
	session, err := p.acceptReset(ovpnTestResetWithPacketId(t, profile, ovpnSessionId{1}, 1), ovpnPacketIdTestTransport(), started)
	if err != nil {
		t.Fatalf("a reset with packet id 1: %v", err)
	}
	kc, _, err := ParseOpenVpnTlsCryptV2ClientKeyPem([]byte(profile.TlsCryptV2KeyPem))
	if err != nil {
		t.Fatal(err)
	}
	control, err := newOvpnTlsCryptKeys(kc, false)
	if err != nil {
		t.Fatal(err)
	}
	dataKey, err := newOvpnDataKey(0, make([]byte, ovpnKeyMaterialSize), started)
	if err != nil {
		t.Fatal(err)
	}
	session.dataKeys.Store(&ovpnDataKeys{primary: dataKey})
	return &ovpnPacketIdTest{proxy: p, session: session, control: control, dataKey: dataKey, profile: profile, started: started}
}

func ovpnPacketIdTestTransport() ovpnTransport {
	return &ovpnRefreshingTestTransport{beforeRegistration: func() {}}
}

// A data packet as the client seals it, with any packet id and payload.
func (self *ovpnPacketIdTest) dataPacket(packetId uint32, payload []byte) []byte {
	packet := binary.BigEndian.AppendUint32(nil, ovpnDataV2Header(self.dataKey.keyId, self.session.peerId))
	packet = binary.BigEndian.AppendUint32(packet, packetId)
	nonce := self.dataKey.decrypt.nonce(packetId)
	sealed := self.dataKey.decrypt.aead.Seal(nil, nonce[:], payload, packet)
	packet = append(packet, sealed[len(payload):]...)
	return append(packet, sealed[:len(payload)]...)
}

// A standalone ack of nothing, the smallest control packet.
func (self *ovpnPacketIdTest) ackPacket(packetId uint32) []byte {
	return self.control.wrap(ovpnTlsCryptHeader{
		header:    ovpnHeader(ovpnOpAckV1, 0),
		sessionId: self.session.clientSessionId,
		packetId:  packetId,
		netTime:   uint32(self.started.Unix()),
	}, appendOvpnControlMessage(nil, &ovpnControlMessage{}))
}

// Whether a packet received the given time after the start moved the session's
// receive timeout.
func (self *ovpnPacketIdTest) heardAt(after time.Duration) bool {
	return self.session.lastReceiveNanos.Load() == self.started.Add(after).UnixNano()
}

func TestOpenVpnRefusesDataPacketIdZero(t *testing.T) {
	test := newOvpnPacketIdTest(t)
	if err := test.session.receiveData(test.dataPacket(0, ovpnPingMessage), test.started.Add(time.Second)); err == nil {
		t.Errorf("a data packet with id 0 was accepted")
	}
	if test.heardAt(time.Second) || test.proxy.packetsFromClient.Load() != 0 {
		t.Errorf("a data packet with id 0 counted as received traffic")
	}
	if err := test.session.receiveData(test.dataPacket(1, ovpnPingMessage), test.started.Add(2*time.Second)); err != nil {
		t.Errorf("a data packet with id 1: %v", err)
	}
	if !test.heardAt(2*time.Second) || test.proxy.packetsFromClient.Load() != 1 {
		t.Errorf("a data packet with id 1 did not count as received traffic")
	}
}

func TestOpenVpnRefusesControlPacketIdZero(t *testing.T) {
	test := newOvpnPacketIdTest(t)
	if err := test.session.receiveControl(test.ackPacket(0), test.started.Add(time.Second)); err == nil {
		t.Errorf("a control packet with id 0 was accepted")
	}
	if test.heardAt(time.Second) {
		t.Errorf("a control packet with id 0 moved the receive timeout")
	}
	if err := test.session.receiveControl(test.ackPacket(2), test.started.Add(2*time.Second)); err != nil || !test.heardAt(2*time.Second) {
		t.Errorf("a control packet with id 2: %v", err)
	}
}

// The reset that would open a session goes through the same check.
func TestOpenVpnRefusesResetPacketIdZero(t *testing.T) {
	test := newOvpnPacketIdTest(t)
	reset := ovpnTestResetWithPacketId(t, test.profile, ovpnSessionId{2}, 0)
	if session, err := test.proxy.acceptReset(reset, ovpnPacketIdTestTransport(), test.started); err == nil || session != nil {
		t.Errorf("a reset with packet id 0 opened a session")
	}
	if refusals := test.proxy.Stats().Refusals["bad_packet"]; refusals != 1 {
		t.Errorf("%d refusals counted for a reset with packet id 0, want 1", refusals)
	}
	// The refused reset is not noted, so the session id is still free.
	reset = ovpnTestResetWithPacketId(t, test.profile, ovpnSessionId{2}, 1)
	if _, err := test.proxy.acceptReset(reset, ovpnPacketIdTestTransport(), test.started); err != nil {
		t.Errorf("a reset with packet id 1 after it: %v", err)
	}
}

func TestOpenVpnEmptyDataPayloadIsNotTraffic(t *testing.T) {
	test := newOvpnPacketIdTest(t)
	if err := test.session.receiveData(test.dataPacket(1, nil), test.started.Add(time.Second)); err == nil {
		t.Errorf("a data packet without a payload was accepted")
	}
	if test.heardAt(time.Second) || test.proxy.packetsFromClient.Load() != 0 {
		t.Errorf("a data packet without a payload counted as received traffic")
	}
	// It took no place in the replay window, and one byte is a payload.
	if err := test.session.receiveData(test.dataPacket(1, []byte{0}), test.started.Add(2*time.Second)); err != nil {
		t.Errorf("a data packet with one byte and the same id: %v", err)
	}
	if !test.heardAt(2*time.Second) || test.proxy.packetsFromClient.Load() != 1 {
		t.Errorf("a data packet with one byte did not count as received traffic")
	}
}
