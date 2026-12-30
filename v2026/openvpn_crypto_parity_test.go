package proxy

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/userwireguard/v2026/replay"
)

// Parity of the bridge's own crypto, openvpn_tlscrypt.go and the data channel
// of openvpn_session.go, with implementations that are not ours:
//
//   - published vectors as Go's own crypto tests carry them: NIST SP 800-38A
//     (crypto/cipher), RFC 4231 (crypto/hmac) and AES-256-GCM
//     (crypto/cipher/gcm_test.go);
//   - the keys and packets of two local openvpn processes talking to each other
//     (openvpn-vectors.json, recorded by testdata/openvpn/capture);
//   - the ovpnReference functions below, a second composition of Go's crypto
//     packages written from the OpenVPN wire protocol. They use none of the
//     bridge's functions or constants, and judge random inputs;
//   - WireGuard's replay filter, for the replay window.
//
// Every key here was made for a test and protects nothing.

// Where the bridge differed from openvpn 2.6.19, which refuses both, until
// fix/openvpn-packet-id-1219 made it refuse them too. Each holds what the
// bridge does, and the test named after each pins it; a change that makes the
// bridge take one again sets its constant to true.
const (
	// an authentic data or control packet with packet id 0
	// (TestOpenVpnPacketIdZeroMatchesOpenVpn)
	ovpnBridgeTakesPacketIdZero = false
	// an authentic data packet with nothing in it
	// (TestOpenVpnEmptyDataPayloadMatchesOpenVpn)
	ovpnBridgeTakesEmptyDataPayload = false
)

// ---- the reference composition ----

// The tag of tls-crypt: HMAC-SHA256 under bytes 64 to 96 of a 128 byte key.
func ovpnReferenceTag(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, key[64:96])
	for _, part := range parts {
		mac.Write(part)
	}
	return mac.Sum(nil)
}

// AES-256-CTR under bytes 0 to 32 of a 128 byte key, from the counter block in
// the tag's first 16 bytes.
func ovpnReferenceCtr(key []byte, tag []byte, b []byte) []byte {
	block, err := aes.NewCipher(key[0:32])
	if err != nil {
		panic(err)
	}
	out := make([]byte, len(b))
	cipher.NewCTR(block, tag[0:16]).XORKeyStream(out, b)
	return out
}

// A tls-crypt control packet: opcode and key id, session id, packet id and
// time (17 bytes) || tag || ciphertext.
func ovpnReferenceWrap(key []byte, header []byte, cleartext []byte) []byte {
	tag := ovpnReferenceTag(key, header, cleartext)
	return bytes.Join([][]byte{header, tag, ovpnReferenceCtr(key, tag, cleartext)}, nil)
}

// Unwraps as openvpn does, and as the bridge does with packet id 0.
func ovpnReferenceUnwrap(key []byte, packet []byte) ([]byte, bool) {
	if len(packet) < 17+32 {
		return nil, false
	}
	header, tag := packet[:17], packet[17:49]
	cleartext := ovpnReferenceCtr(key, tag, packet[49:])
	if !bytes.Equal(ovpnReferenceTag(key, header, cleartext), tag) {
		return cleartext, false
	}
	if binary.BigEndian.Uint32(header[9:13]) == 0 && !ovpnBridgeTakesPacketIdZero {
		return nil, false
	}
	return cleartext, true
}

// A wrapped client key (WKc): tag || AES-256-CTR(Kc || metadata) || length,
// the length counting itself and covered by the tag.
func ovpnReferenceWrapClientKey(serverKey []byte, kc []byte, metadata []byte) []byte {
	return ovpnReferenceWrapClientKeyAs(serverKey, kc, metadata, 32+len(kc)+len(metadata)+2)
}

// The same with a length that may not be the WKc's, authenticated as it is.
func ovpnReferenceWrapClientKeyAs(serverKey []byte, kc []byte, metadata []byte, wkcLen int) []byte {
	length := binary.BigEndian.AppendUint16(nil, uint16(wkcLen))
	tag := ovpnReferenceTag(serverKey, length, kc, metadata)
	return bytes.Join([][]byte{tag, ovpnReferenceCtr(serverKey, tag, append(bytes.Clone(kc), metadata...)), length}, nil)
}

// The Kc and metadata of a WKc, which is at most 1024 bytes and holds at least
// the 256 byte Kc.
func ovpnReferenceUnwrapClientKey(serverKey []byte, wkc []byte) (kc []byte, metadata []byte, ok bool) {
	if len(wkc) < 32+256+2 || 1024 < len(wkc) {
		return nil, nil, false
	}
	length := wkc[len(wkc)-2:]
	if int(length[0])<<8+int(length[1]) != len(wkc) {
		return nil, nil, false
	}
	plaintext := ovpnReferenceCtr(serverKey, wkc[:32], wkc[32:len(wkc)-2])
	if !bytes.Equal(ovpnReferenceTag(serverKey, length, plaintext), wkc[:32]) {
		return nil, nil, false
	}
	return plaintext[:256], plaintext[256:], true
}

// The GCM and nonce of one direction of the data channel: the cipher key is
// bytes 0 to 32 of a 128 byte key, and the nonce the packet id followed by
// bytes 64 to 72.
func ovpnReferenceGcm(key []byte, packetId []byte) (cipher.AEAD, []byte) {
	block, err := aes.NewCipher(key[0:32])
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm, append(bytes.Clone(packetId), key[64:72]...)
}

// P_DATA_V2 with AEAD: opcode 9 and key id, 24 bit peer id, packet id || tag ||
// ciphertext, the first 8 bytes being the additional data.
func ovpnReferenceSealData(key []byte, keyId byte, peerId uint32, packetId uint32, plaintext []byte) []byte {
	ad := []byte{9<<3 | keyId, byte(peerId >> 16), byte(peerId >> 8), byte(peerId)}
	ad = binary.BigEndian.AppendUint32(ad, packetId)
	gcm, nonce := ovpnReferenceGcm(key, ad[4:8])
	sealed := gcm.Seal(nil, nonce, plaintext, ad)
	ciphertext, tag := sealed[:len(plaintext)], sealed[len(plaintext):]
	return bytes.Join([][]byte{ad, tag, ciphertext}, nil)
}

// Opens a data packet as openvpn does, and as the bridge does with packet id 0
// and an empty payload.
func ovpnReferenceOpenData(key []byte, packet []byte) ([]byte, bool) {
	if len(packet) < 4+4+16 {
		return nil, false
	}
	gcm, nonce := ovpnReferenceGcm(key, packet[4:8])
	plaintext, err := gcm.Open(nil, nonce, append(bytes.Clone(packet[24:]), packet[8:24]...), packet[:8])
	if err != nil {
		return nil, false
	}
	if binary.BigEndian.Uint32(packet[4:8]) == 0 && !ovpnBridgeTakesPacketIdZero {
		return nil, false
	}
	if len(plaintext) == 0 && !ovpnBridgeTakesEmptyDataPayload {
		return nil, false
	}
	return plaintext, true
}

// The cleartext of a control packet: a count of up to 8 acks, the acked
// message ids and the session id they belong to if there are any, and but for
// P_ACK_V1 the packet's own message id and its payload.
type ovpnReferenceMessage struct {
	acks         []uint32
	ackSessionId []byte
	messageId    uint32
	payload      []byte
}

func ovpnReferenceParseMessage(b []byte, isAck bool) (*ovpnReferenceMessage, bool) {
	r := bytes.NewReader(b)
	m := &ovpnReferenceMessage{ackSessionId: make([]byte, 8)}
	var count uint8
	if binary.Read(r, binary.BigEndian, &count) != nil || 8 < count {
		return nil, false
	}
	if 0 < count {
		m.acks = make([]uint32, count)
		if binary.Read(r, binary.BigEndian, m.acks) != nil {
			return nil, false
		}
		if _, err := io.ReadFull(r, m.ackSessionId); err != nil {
			return nil, false
		}
	}
	if !isAck && binary.Read(r, binary.BigEndian, &m.messageId) != nil {
		return nil, false
	}
	m.payload = b[len(b)-r.Len():]
	return m, true
}

// The TLS 1.3 exporter with no context (RFC 8446, 7.5), from the exporter
// master secret of a handshake.
func ovpnReferenceExporter(t testing.TB, exporterSecret []byte, label string, length int) []byte {
	t.Helper()
	var newHash func() hash.Hash
	switch len(exporterSecret) {
	case 32:
		newHash = sha256.New
	case 48:
		newHash = sha512.New384
	default:
		t.Fatalf("an exporter secret of %d bytes", len(exporterSecret))
	}
	expandLabel := func(secret []byte, label string, context []byte, length int) []byte {
		info := binary.BigEndian.AppendUint16(nil, uint16(length))
		info = append(info, byte(len("tls13 ")+len(label)))
		info = append(info, "tls13 "+label...)
		info = append(info, byte(len(context)))
		info = append(info, context...)
		out, err := hkdf.Expand(newHash, secret, string(info), length)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	emptyHash := newHash().Sum(nil)
	derived := expandLabel(exporterSecret, label, emptyHash, len(emptyHash))
	return expandLabel(derived, "exporter", emptyHash, length)
}

// ---- random cases ----

// Random cases of one test. The seed is logged; OPENVPN_PARITY_SEED repeats a
// run.
type ovpnParityRand struct {
	*rand.Rand
}

func newOvpnParityRand(t testing.TB) *ovpnParityRand {
	t.Helper()
	seed := rand.Uint64()
	if text := os.Getenv("OPENVPN_PARITY_SEED"); text != "" {
		var err error
		if seed, err = strconv.ParseUint(text, 10, 64); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("OPENVPN_PARITY_SEED=%d", seed)
	// a fixed generator, so that the seed repeats the cases
	return &ovpnParityRand{rand.New(rand.NewPCG(seed, 0))}
}

func (self *ovpnParityRand) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(self.Uint32())
	}
	return b
}

// A changed copy of a packet: a flipped bit, a cut or a longer end, or a part
// written over.
func (self *ovpnParityRand) damage(b []byte) []byte {
	out := bytes.Clone(b)
	switch n := self.IntN(8); {
	case len(out) == 0 || n == 0:
		return append(out, self.bytes(1+self.IntN(40))...)
	case n == 1:
		return out[:self.IntN(len(out))]
	case n == 2:
		// random bytes may be the ones already there
		for bytes.Equal(out, b) {
			copy(out[self.IntN(len(out)):], self.bytes(1+self.IntN(20)))
		}
	default:
		out[self.IntN(len(out))] ^= 1 << self.IntN(8)
	}
	return out
}

// ---- fixtures ----

type ovpnRecordedVectors struct {
	ServerKeyPem string `json:"server_key_pem"`
	ClientKeys   []struct {
		UserMetadata []byte `json:"user_metadata"`
		Pem          string `json:"pem"`
	} `json:"client_keys"`
	KeyLabel string `json:"key_label"`
	Keys     []struct {
		ExporterSecret string `json:"exporter_secret"`
		KeyMaterial    string `json:"key_material"`
	} `json:"keys"`
	DynamicTlsCrypt string               `json:"dynamic_tls_crypt"`
	Packets         []ovpnRecordedPacket `json:"packets"`
	// control packets of a session without tls-crypt
	PlainPackets []ovpnRecordedPacket `json:"plain_packets"`
}

type ovpnRecordedPacket struct {
	FromClient bool   `json:"from_client"`
	Data       []byte `json:"data"`
}

// The index in client_keys of the key the recorded session used.
const ovpnRecordedSessionClientKey = 2

func readOvpnVectors(t testing.TB) *ovpnRecordedVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/openvpn/openvpn-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	vectors := &ovpnRecordedVectors{}
	if err := json.Unmarshal(b, vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The bytes of a PEM text, read without the bridge's parsers.
func ovpnPemBytes(t testing.TB, text string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		t.Fatalf("not PEM: %q", text)
	}
	return block.Bytes
}

// Both ends of a tls-crypt session as the bridge holds them.
func newOvpnParityKeys(t testing.TB, kc []byte) (server *ovpnTlsCryptKeys, client *ovpnTlsCryptKeys) {
	t.Helper()
	server, err := newOvpnTlsCryptKeys(kc, true)
	if err != nil {
		t.Fatal(err)
	}
	client, err = newOvpnTlsCryptKeys(kc, false)
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

// The bridge's data key, and one with the directions swapped, which is the
// client's.
func newOvpnParityDataKeys(t testing.TB, keyId byte, material []byte) (server *ovpnDataKey, client *ovpnDataKey) {
	t.Helper()
	server, err := newOvpnDataKey(keyId, material, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	client, err = newOvpnDataKey(keyId, append(bytes.Clone(material[128:]), material[:128]...), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

// ---- standard vectors ----

// NIST SP 800-38A F.5.5 (AES-256-CTR, as Go's crypto/cipher/ctr_aes_test.go has
// it) and RFC 4231 (HMAC-SHA256, as Go's crypto/hmac/hmac_test.go has it),
// through the places the keys have in an OpenVPN key. The rest of the key is
// filled, so a wrong offset shows.
func TestOpenVpnTlsCryptKeysMatchStandardVectors(t *testing.T) {
	key := bytes.Repeat([]byte{0xa5}, 128)
	copy(key[0:32], mustHex(t, "603deb1015ca71be2b73aef0857d7781 1f352c073b6108d72d9810a30914dff4"))
	direction, err := newOvpnTlsCryptDirection(key)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := mustHex(t, `6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
		30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710`)
	want := mustHex(t, `601ec313775789a5b7a7f504bbf3d228 f443e3ca4d62b59aca84e990cacaf5c5
		2b0930daa23de94ce87017ba2d84988d dfc9c58db67aada613c2dd08457941a6`)
	got := make([]byte, len(plaintext))
	cipher.NewCTR(direction.block, mustHex(t, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")).XORKeyStream(got, plaintext)
	if !bytes.Equal(got, want) {
		t.Errorf("AES-256-CTR = %x, want %x", got, want)
	}

	// HMAC pads a short key with zeros, so RFC 4231's keys of up to 32 bytes
	// have a 32 byte form
	for _, c := range []struct {
		key  string
		data string
		mac  string
	}{
		{strings.Repeat("0b", 20), hex.EncodeToString([]byte("Hi There")),
			"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
		{hex.EncodeToString([]byte("Jefe")), hex.EncodeToString([]byte("what do ya want for nothing?")),
			"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
		{strings.Repeat("aa", 20), strings.Repeat("dd", 50),
			"773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"},
		{"0102030405060708090a0b0c0d0e0f10111213141516171819", strings.Repeat("cd", 50),
			"82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"},
	} {
		key := bytes.Repeat([]byte{0xa5}, 128)
		clear(key[64:96])
		copy(key[64:96], mustHex(t, c.key))
		direction, err := newOvpnTlsCryptDirection(key)
		if err != nil {
			t.Fatal(err)
		}
		mac := direction.mac()
		mac.Write(mustHex(t, c.data))
		if got := mac.Sum(nil); !bytes.Equal(got, mustHex(t, c.mac)) {
			t.Errorf("HMAC-SHA256 with key %s = %x, want %s", c.key, got, c.mac)
		}
	}
}

// The AES-256-GCM case of Go's crypto/cipher/gcm_test.go with a 96 bit nonce,
// 51 bytes of plaintext and additional data, with the nonce made as the data
// channel makes it: the packet id, then the implicit iv.
func TestOpenVpnDataChannelMatchesGcmVector(t *testing.T) {
	key := bytes.Repeat([]byte{0xa5}, 128)
	copy(key[0:32], mustHex(t, "feffe9928665731c6d6a8f9467308308 feffe9928665731c6d6a8f9467308308"))
	copy(key[64:72], mustHex(t, "b57cc983e6b180e7"))
	aead, err := newOvpnAead(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := aead.nonce(0xe1934f5d)
	if want := mustHex(t, "e1934f5db57cc983e6b180e7"); !bytes.Equal(nonce[:], want) {
		t.Fatalf("nonce = %x, want %x", nonce, want)
	}
	plaintext := mustHex(t, `73ed042327f70fe9c572a61545eda8b2 a0c6e1d6c291ef19248e973aee6c3120
		12f490c2c6f6166f4a59431e182663fc aea05a`)
	additional := mustHex(t, `0a8a18a7150e940c3d87b38e73baee9a 5c049ee21795663e264b694a949822b6
		39092d0e67015e86363583fcf0ca645a f9f43375f05fdb4ce84f411dcbca73c2 220dea03a20115d2e51398344b16bee1
		ed7c499b353d6c597af8`)
	want := mustHex(t, `fc1ae2b5dcd2c4176c3f538b4c3cc211 97f79e608cc3730167936382e4b1e5a7
		b75ae1678bcebd876705477eb0e0fdbb cda92fb9a0dc58c8d8f84fb590e0422e 6077ef`)
	if got := aead.aead.Seal(nil, nonce[:], plaintext, additional); !bytes.Equal(got, want) {
		t.Errorf("AES-256-GCM = %x, want %x", got, want)
	}
}

// ---- packets of real openvpn processes ----

// Every key openvpn made reads, unwraps and wraps again as the same bytes.
func TestOpenVpnTlsCryptV2KeysMatchOpenVpn(t *testing.T) {
	v := readOvpnVectors(t)
	serverKey, err := ParseOpenVpnTlsCryptV2ServerKeyPem([]byte(v.ServerKeyPem))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(serverKey.Pem()); got != v.ServerKeyPem {
		t.Errorf("server key PEM = %q, want %q", got, v.ServerKeyPem)
	}
	longest := 0
	for i, c := range v.ClientKeys {
		raw := ovpnPemBytes(t, c.Pem)
		kc, wkc, err := ParseOpenVpnTlsCryptV2ClientKeyPem([]byte(c.Pem))
		if err != nil {
			t.Fatal(err)
		}
		unwrapped, metadata, err := serverKey.UnwrapClientKey(wkc)
		if err != nil || !bytes.Equal(kc, raw[:256]) || !bytes.Equal(unwrapped, raw[:256]) {
			t.Fatalf("client key %d: %v", i, err)
		}
		if c.UserMetadata == nil {
			// openvpn's default: type 1 and the time in 8 bytes
			if len(metadata) != 9 || metadata[0] != OpenVpnTlsCryptV2MetadataTypeTimestamp {
				t.Errorf("client key %d: metadata %x", i, metadata)
			}
		} else if want := append([]byte{OpenVpnTlsCryptV2MetadataTypeUser}, c.UserMetadata...); !bytes.Equal(metadata, want) {
			t.Errorf("client key %d: metadata %x, want %x", i, metadata, want)
		}
		if got, err := serverKey.WrapClientKey(kc, metadata); err != nil || !bytes.Equal(got, raw[256:]) {
			t.Errorf("client key %d wrapped again differs (%v)", i, err)
		}
		longest = max(longest, len(metadata))
	}
	// the recording has a key with the most metadata openvpn takes
	if longest != OpenVpnTlsCryptV2MaxMetadataSize {
		t.Errorf("the longest metadata is %d bytes, want %d", longest, OpenVpnTlsCryptV2MaxMetadataSize)
	}
}

// Every control packet of the recorded session unwraps, and its header and
// cleartext wrap again as the same bytes, in both directions. Two openvpn 2.6
// ends wrap those of a renegotiated key with Kc xor an exporter's output
// (dynamic tls-crypt); the bridge does not offer that to its clients, so the
// test makes that key.
func TestOpenVpnTlsCryptMatchesOpenVpnPackets(t *testing.T) {
	v := readOvpnVectors(t)
	clientKey := ovpnPemBytes(t, v.ClientKeys[ovpnRecordedSessionClientKey].Pem)
	firstServer, firstClient := newOvpnParityKeys(t, clientKey[:256])
	dynamicKey := mustHex(t, v.DynamicTlsCrypt)
	for i := range dynamicKey {
		dynamicKey[i] ^= clientKey[i]
	}
	dynamicServer, dynamicClient := newOvpnParityKeys(t, dynamicKey)
	// the bridge's session of the recorded client, for each of the two keys
	clientSessionId := ovpnSessionId(v.Packets[0].Data[1:9])
	firstSession := &ovpnSession{tlsCrypt: firstServer, clientSessionId: clientSessionId}
	dynamicSession := &ovpnSession{tlsCrypt: dynamicServer, clientSessionId: clientSessionId}
	otherSession := &ovpnSession{tlsCrypt: firstServer, clientSessionId: ovpnSessionId{1}}
	seen := map[string]int{}
	for i, p := range v.Packets {
		opcode := ovpnOpcode(p.Data[0])
		if opcode == ovpnOpDataV2 {
			continue
		}
		server, client, session := firstServer, firstClient, firstSession
		if 0 < ovpnKeyId(p.Data[0]) {
			server, client, session = dynamicServer, dynamicClient, dynamicSession
		}
		sender, receiver := server, client
		if p.FromClient {
			sender, receiver = client, server
		}
		packet := p.Data
		if opcode == ovpnOpHardResetClientV3 || opcode == ovpnOpControlWkcV1 {
			wrapped, wkc, err := splitOvpnWkc(p.Data)
			if err != nil || !bytes.Equal(wkc, clientKey[256:]) {
				t.Fatalf("packet %d: the WKc is not the client's (%v)", i, err)
			}
			packet = wrapped
		}
		header, cleartext, err := receiver.unwrap(packet)
		if err != nil {
			t.Errorf("packet %d (%s): %v", i, ovpnOpcodeName(opcode), err)
			continue
		}
		if got := sender.wrap(header, cleartext); !bytes.Equal(got, packet) {
			t.Errorf("packet %d (%s) wrapped again = %x, want %x", i, ovpnOpcodeName(opcode), got, packet)
		}
		if _, _, err := sender.unwrap(packet); err == nil {
			t.Errorf("packet %d (%s) unwrapped with the other direction's key", i, ovpnOpcodeName(opcode))
		}
		for j := range packet {
			changed := bytes.Clone(packet)
			changed[j] ^= 1 << (j % 8)
			if _, _, err := receiver.unwrap(changed); err == nil {
				t.Errorf("packet %d (%s) with byte %d changed unwrapped", i, ovpnOpcodeName(opcode), j)
			}
		}
		if p.FromClient {
			if _, got, err := session.unwrapControl(p.Data); err != nil || !bytes.Equal(got, cleartext) {
				t.Errorf("packet %d (%s): the session read %x (%v), want %x", i, ovpnOpcodeName(opcode), got, err, cleartext)
			}
			if _, _, err := session.unwrapControl(p.Data); !errors.Is(err, errOvpnReplay) {
				t.Errorf("packet %d (%s) twice: %v", i, ovpnOpcodeName(opcode), err)
			}
			if _, _, err := otherSession.unwrapControl(p.Data); err == nil {
				t.Errorf("packet %d (%s) was read by another client's session", i, ovpnOpcodeName(opcode))
			}
		}
		seen[fmt.Sprintf("%s client=%t", ovpnOpcodeName(opcode), p.FromClient)]++
	}
	// each end answers the other's soft reset with its own
	for _, kind := range []string{
		"P_CONTROL_HARD_RESET_CLIENT_V3 client=true", "P_CONTROL_HARD_RESET_SERVER_V2 client=false",
		"P_CONTROL_V1 client=true", "P_CONTROL_V1 client=false",
		"P_ACK_V1 client=true", "P_ACK_V1 client=false",
		"P_CONTROL_SOFT_RESET_V1 client=true", "P_CONTROL_SOFT_RESET_V1 client=false",
	} {
		if seen[kind] == 0 {
			t.Errorf("the recording has no %s: %v", kind, seen)
		}
	}
	// the packets of a session without tls-crypt
	for i, p := range v.PlainPackets {
		if _, _, err := firstServer.unwrap(p.Data); err == nil {
			t.Errorf("plain packet %d unwrapped", i)
		}
	}
}

// The bridge reads a control message as the reference does, and writes it
// again as the same bytes: those of both recorded sessions, each of them cut
// at every length, and random ones.
func TestOpenVpnControlMessageMatchesOpenVpnPackets(t *testing.T) {
	v := readOvpnVectors(t)
	r := newOvpnParityRand(t)
	accepted, refused := 0, 0
	check := func(b []byte, isAck bool) *ovpnReferenceMessage {
		want, wantOk := ovpnReferenceParseMessage(b, isAck)
		got, err := parseOvpnControlMessage(b, !isAck)
		if (err == nil) != wantOk {
			t.Fatalf("message %x (ack %t): err = %v, the reference accepts = %t", b, isAck, err, wantOk)
		}
		if !wantOk {
			refused++
			return nil
		}
		accepted++
		if !slices.Equal(got.acks, want.acks) || !bytes.Equal(got.ackSessionId[:], want.ackSessionId) ||
			got.hasMessageId != !isAck || got.messageId != want.messageId || !bytes.Equal(got.payload, want.payload) {
			t.Fatalf("message %x (ack %t) = %+v, want %+v", b, isAck, got, want)
		}
		if again := appendOvpnControlMessage(nil, got); !bytes.Equal(again, b) {
			t.Fatalf("message %x (ack %t) written again as %x", b, isAck, again)
		}
		return want
	}

	clientKey := ovpnPemBytes(t, v.ClientKeys[ovpnRecordedSessionClientKey].Pem)[:256]
	dynamicKey := mustHex(t, v.DynamicTlsCrypt)
	for i := range dynamicKey {
		dynamicKey[i] ^= clientKey[i]
	}
	seen := map[string]int{}
	for _, session := range []struct {
		name     string
		packets  []ovpnRecordedPacket
		tlsCrypt bool
	}{{"tls-crypt", v.Packets, true}, {"plain", v.PlainPackets, false}} {
		// the first packet of each end has its session id
		sessionIds := map[bool][]byte{}
		for _, p := range session.packets {
			if _, ok := sessionIds[p.FromClient]; !ok && ovpnOpcode(p.Data[0]) != ovpnOpDataV2 {
				sessionIds[p.FromClient] = p.Data[1:9]
			}
		}
		// each end numbers its messages from 0 on each key
		nextMessageIds := map[string]uint32{}
		for i, p := range session.packets {
			opcode := p.Data[0] >> 3
			if opcode == 9 {
				continue
			}
			message := p.Data[9:]
			if session.tlsCrypt {
				key, packet := clientKey, p.Data
				if 0 < p.Data[0]&7 {
					key = dynamicKey
				}
				if opcode == 10 {
					packet = packet[:len(packet)-int(binary.BigEndian.Uint16(packet[len(packet)-2:]))]
				}
				half := key[:128]
				if p.FromClient {
					half = key[128:]
				}
				var ok bool
				if message, ok = ovpnReferenceUnwrap(half, packet); !ok {
					t.Fatalf("%s packet %d does not authenticate", session.name, i)
				}
			}
			m := check(message, opcode == 5)
			if m == nil {
				t.Fatalf("%s packet %d: message %x refused", session.name, i, message)
			}
			if 0 < len(m.acks) && !bytes.Equal(m.ackSessionId, sessionIds[!p.FromClient]) {
				t.Errorf("%s packet %d acks session %x, want %x", session.name, i, m.ackSessionId, sessionIds[!p.FromClient])
			}
			if opcode != 5 {
				sequence := fmt.Sprint(p.FromClient, p.Data[0]&7)
				if nextMessageIds[sequence] < m.messageId {
					t.Errorf("%s packet %d has message id %d after %d", session.name, i, m.messageId, nextMessageIds[sequence])
				}
				nextMessageIds[sequence] = max(nextMessageIds[sequence], m.messageId+1)
			}
			for n := range message {
				check(message[:n], opcode == 5)
			}
			seen[fmt.Sprintf("%s opcode %d", session.name, opcode)]++
			seen[fmt.Sprintf("%d acks", min(len(m.acks), 2))]++
		}
	}
	// the plain session starts with the other client reset
	for _, kind := range []string{
		"plain opcode 4", "plain opcode 5", "plain opcode 7", "plain opcode 8",
		"tls-crypt opcode 3", "tls-crypt opcode 4", "tls-crypt opcode 5", "tls-crypt opcode 8", "tls-crypt opcode 10",
		"0 acks", "1 acks", "2 acks",
	} {
		if seen[kind] == 0 {
			t.Errorf("the recording has no message with %s: %v", kind, seen)
		}
	}
	for range 20000 {
		count := r.IntN(12)
		isAck := r.IntN(2) == 0
		size := 1 + 4*count + 8
		if !isAck {
			size += r.IntN(60)
		}
		b := r.bytes(size)
		b[0] = byte(count)
		if count == 0 && isAck {
			b = b[:1]
		}
		check(b, isAck)
	}
	if accepted < 1000 || refused < 1000 {
		t.Errorf("%d accepted and %d refused", accepted, refused)
	}
}

// The keying material openvpn took from its exporter is what the exporter
// gives for the bridge's label and length, and with it every recorded data
// packet opens once and seals again as the same bytes, in both directions and
// on both keys.
func TestOpenVpnDataChannelMatchesOpenVpnPackets(t *testing.T) {
	v := readOvpnVectors(t)
	if v.KeyLabel != ovpnEkmDataKeysLabel {
		t.Errorf("the exporter label is %q, openvpn's is %q", ovpnEkmDataKeysLabel, v.KeyLabel)
	}
	var servers, clients []*ovpnDataKey
	for i, key := range v.Keys {
		material := mustHex(t, key.KeyMaterial)
		if got := ovpnReferenceExporter(t, mustHex(t, key.ExporterSecret), ovpnEkmDataKeysLabel, ovpnKeyMaterialSize); !bytes.Equal(got, material) {
			t.Fatalf("key %d: exported %x, openvpn's is %x", i, got, material)
		}
		server, client := newOvpnParityDataKeys(t, byte(i), material)
		servers, clients = append(servers, server), append(clients, client)
	}
	seen := map[string]int{}
	pings, occs := 0, 0
	for i, p := range v.Packets {
		if ovpnOpcode(p.Data[0]) != ovpnOpDataV2 {
			continue
		}
		keyId := ovpnKeyId(p.Data[0])
		if len(servers) <= int(keyId) {
			t.Fatalf("packet %d: no key %d recorded", i, keyId)
		}
		sender, receiver := servers[keyId], clients[keyId]
		if p.FromClient {
			sender, receiver = clients[keyId], servers[keyId]
		}
		plaintext, err := receiver.open(bytes.Clone(p.Data))
		if err != nil {
			t.Errorf("packet %d: %v", i, err)
			continue
		}
		if _, err := receiver.open(bytes.Clone(p.Data)); !errors.Is(err, errOvpnReplay) {
			t.Errorf("packet %d opened twice: %v", i, err)
		}
		if _, err := sender.open(bytes.Clone(p.Data)); err == nil {
			t.Errorf("packet %d opened with the other direction's key", i)
		}
		peerId, ok := ovpnDataV2PeerId(p.Data)
		if !ok {
			t.Errorf("packet %d has no peer id", i)
		}
		sender.sendPacketId.Store(binary.BigEndian.Uint32(p.Data[4:8]) - 1)
		if got, ok := sender.seal(nil, peerId, plaintext); !ok || !bytes.Equal(got, p.Data) {
			t.Errorf("packet %d sealed again = %x, want %x", i, got, p.Data)
		}
		switch {
		case bytes.Equal(plaintext, ovpnPingMessage):
			pings++
		case bytes.HasPrefix(plaintext, ovpnOccMagic):
			occs++
		default:
			t.Errorf("packet %d is neither a ping nor an option message: %x", i, plaintext)
		}
		seen[fmt.Sprintf("key=%d client=%t", keyId, p.FromClient)]++
	}
	for _, kind := range []string{"key=0 client=true", "key=0 client=false", "key=1 client=true", "key=1 client=false"} {
		if seen[kind] == 0 {
			t.Errorf("the recording has no data packet with %s: %v", kind, seen)
		}
	}
	if pings == 0 || occs == 0 {
		t.Errorf("the recording has %d pings and %d option messages", pings, occs)
	}
}

// ---- random inputs against the reference ----

// Wraps and unwraps random control packets of every size up to past a
// datagram's, and refuses exactly the damaged ones the reference refuses.
func TestOpenVpnTlsCryptMatchesReference(t *testing.T) {
	r := newOvpnParityRand(t)
	accepted, refused := 0, 0
	for i := range 4000 {
		kc := r.bytes(256)
		server, client := newOvpnParityKeys(t, kc)
		size := i
		if 1600 <= i {
			size = r.IntN(80)
		}
		cleartext := r.bytes(size)
		// packet id 0, which openvpn refuses, and the ids at the ends
		packetId := r.Uint32()
		if r.IntN(4) == 0 {
			packetId = []uint32{0, 1, math.MaxUint32}[r.IntN(3)]
		}
		h := ovpnTlsCryptHeader{header: byte(r.Uint32()), sessionId: ovpnSessionId(r.bytes(8)), packetId: packetId, netTime: r.Uint32()}
		header := append([]byte{h.header}, h.sessionId[:]...)
		header = binary.BigEndian.AppendUint32(header, h.packetId)
		header = binary.BigEndian.AppendUint32(header, h.netTime)

		// the server sends with the first half of Kc, the client with the second
		for _, side := range []struct {
			sender   *ovpnTlsCryptKeys
			receiver *ovpnTlsCryptKeys
			key      []byte
		}{{server, client, kc[:128]}, {client, server, kc[128:]}} {
			want := ovpnReferenceWrap(side.key, header, cleartext)
			packet := side.sender.wrap(h, cleartext)
			if !bytes.Equal(packet, want) {
				t.Fatalf("kc %x header %x cleartext %x: wrap = %x, want %x", kc, header, cleartext, packet, want)
			}
			for _, b := range [][]byte{packet, r.damage(packet), packet[:min(len(packet), r.IntN(60))]} {
				wantCleartext, wantOk := ovpnReferenceUnwrap(side.key, b)
				gotHeader, got, err := side.receiver.unwrap(b)
				if (err == nil) != wantOk {
					t.Fatalf("kc %x packet %x: unwrap err = %v, the reference accepts = %t", kc, b, err, wantOk)
				}
				if !wantOk {
					refused++
					if got != nil {
						t.Fatalf("kc %x packet %x: refused, but returned %x", kc, b, got)
					}
					continue
				}
				accepted++
				if gotHeader != h || !bytes.Equal(got, wantCleartext) {
					t.Fatalf("kc %x packet %x: unwrap = %+v %x, want %+v %x", kc, b, gotHeader, got, h, wantCleartext)
				}
			}
		}
	}
	// about 8000 authentic packets, fewer once the bridge refuses packet id 0 as
	// openvpn does
	if accepted < 7000 || refused < 8000 {
		t.Errorf("%d accepted and %d refused", accepted, refused)
	}
	for _, size := range []int{0, 128, 255, 257, 512} {
		if _, err := newOvpnTlsCryptKeys(make([]byte, size), true); err == nil {
			t.Errorf("a client key of %d bytes was taken", size)
		}
	}
}

// Wraps and unwraps a client key with metadata of every size, and refuses
// exactly the WKcs the reference refuses, among them authentic ones of a wrong
// size.
func TestOpenVpnTlsCryptV2MatchesReference(t *testing.T) {
	r := newOvpnParityRand(t)
	accepted, refused := 0, 0
	// 734 bytes of metadata make a WKc of 1024
	for size := range 760 {
		raw, kc, metadata := r.bytes(128), r.bytes(256), r.bytes(size)
		serverKey, err := newOvpnTlsCryptV2ServerKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		want := ovpnReferenceWrapClientKey(raw, kc, metadata)
		wkc, err := serverKey.WrapClientKey(kc, metadata)
		if (err == nil) != (size <= 734) {
			t.Fatalf("metadata of %d bytes: wrap err = %v", size, err)
		}
		if err == nil && !bytes.Equal(wkc, want) {
			t.Fatalf("server key %x kc %x metadata %x: wrap = %x, want %x", raw, kc, metadata, wkc, want)
		}
		candidates := [][]byte{
			want,
			// authentic, with a length that is not the WKc's
			ovpnReferenceWrapClientKeyAs(raw, kc, metadata, len(want)+1),
			ovpnReferenceWrapClientKeyAs(raw, kc, metadata, len(want)-1),
			ovpnReferenceWrapClientKeyAs(raw, kc, metadata, 0),
			// authentic, and too short to hold a Kc
			ovpnReferenceWrapClientKey(raw, kc[:r.IntN(256)], nil),
		}
		for range 6 {
			candidates = append(candidates, r.damage(want))
		}
		for _, b := range candidates {
			wantKc, wantMetadata, wantOk := ovpnReferenceUnwrapClientKey(raw, b)
			gotKc, gotMetadata, err := serverKey.UnwrapClientKey(b)
			if (err == nil) != wantOk {
				t.Fatalf("server key %x WKc %x: unwrap err = %v, the reference accepts = %t", raw, b, err, wantOk)
			}
			if !wantOk {
				refused++
				continue
			}
			accepted++
			if !bytes.Equal(gotKc, wantKc) || !bytes.Equal(gotMetadata, wantMetadata) {
				t.Fatalf("server key %x WKc %x: unwrap = %x %x, want %x %x", raw, b, gotKc, gotMetadata, wantKc, wantMetadata)
			}
		}
		// the fingerprint is a keyed hash of a fixed label
		label := "urnetwork openvpn tls-crypt-v2 server key fingerprint"
		if got, want := serverKey.Fingerprint(), hex.EncodeToString(ovpnReferenceTag(raw, []byte(label))[:8]); got != want {
			t.Fatalf("server key %x: fingerprint %s, want %s", raw, got, want)
		}
	}
	if accepted < 735 || refused < 4000 {
		t.Errorf("%d accepted and %d refused", accepted, refused)
	}
	for _, size := range []int{0, 64, 127, 129, 256} {
		if _, err := newOvpnTlsCryptV2ServerKey(make([]byte, size)); err == nil {
			t.Errorf("a server key of %d bytes was taken", size)
		}
	}
}

// A key the bridge generates and writes as PEM reads with Go's PEM decoder and
// unwraps with the reference; a damaged or other PEM is refused.
func TestOpenVpnTlsCryptV2GeneratedKeysMatchReference(t *testing.T) {
	r := newOvpnParityRand(t)
	for _, size := range []int{0, 1, 17, 733, 734} {
		serverKey, err := GenerateOpenVpnTlsCryptV2ServerKey()
		if err != nil {
			t.Fatal(err)
		}
		raw := ovpnPemBytes(t, string(serverKey.Pem()))
		metadata := r.bytes(size)
		clientPem, err := serverKey.GenerateClientKeyPem(metadata)
		if err != nil {
			t.Fatal(err)
		}
		both := ovpnPemBytes(t, string(clientPem))
		kc, gotMetadata, ok := ovpnReferenceUnwrapClientKey(raw, both[256:])
		if !ok || !bytes.Equal(kc, both[:256]) || !bytes.Equal(gotMetadata, metadata) {
			t.Errorf("metadata of %d bytes: the reference unwrapped %x %x %t", size, kc, gotMetadata, ok)
		}
		// each reader refuses the other's key and a short one
		if _, err := ParseOpenVpnTlsCryptV2ServerKeyPem(clientPem); err == nil {
			t.Errorf("a client key was read as a server key")
		}
		if _, _, err := ParseOpenVpnTlsCryptV2ClientKeyPem(serverKey.Pem()); err == nil {
			t.Errorf("a server key was read as a client key")
		}
		short := pem.EncodeToMemory(&pem.Block{Type: "OpenVPN tls-crypt-v2 client key", Bytes: both[:256+289]})
		if _, _, err := ParseOpenVpnTlsCryptV2ClientKeyPem(short); err == nil {
			t.Errorf("a client key with a WKc of 289 bytes was read")
		}
	}
	if _, err := ParseOpenVpnTlsCryptV2ServerKeyPem([]byte("not PEM")); err == nil {
		t.Errorf("text was read as a server key")
	}
	if _, _, err := ParseOpenVpnTlsCryptV2ClientKeyPem(nil); err == nil {
		t.Errorf("nothing was read as a client key")
	}
}

// Splits the WKc off a first packet at the length in its last two bytes, for
// every length field near the bounds.
func TestOpenVpnWkcSplitMatchesReference(t *testing.T) {
	r := newOvpnParityRand(t)
	split := 0
	for i := range 20000 {
		packet := r.bytes(r.IntN(1200))
		if 2 <= len(packet) {
			length := r.IntN(1100)
			if i%2 == 0 {
				// around the least WKc, the most, and all the packet holds
				length = max(0, []int{290, 1024, len(packet) - 49}[r.IntN(3)]+r.IntN(5)-2)
			}
			binary.BigEndian.PutUint16(packet[len(packet)-2:], uint16(length))
		}
		// a WKc of 290 to 1024 bytes behind at least a whole tls-crypt header
		wantOk := false
		wkcStart := 0
		if 2 < len(packet) {
			length := int(packet[len(packet)-2])<<8 + int(packet[len(packet)-1])
			wkcStart = len(packet) - length
			wantOk = 290 <= length && length <= 1024 && 49 <= wkcStart
		}
		wrapped, wkc, err := splitOvpnWkc(packet)
		if (err == nil) != wantOk {
			t.Fatalf("packet of %d bytes %x: err = %v, the reference splits = %t", len(packet), packet, err, wantOk)
		}
		if wantOk {
			split++
			if !bytes.Equal(wrapped, packet[:wkcStart]) || !bytes.Equal(wkc, packet[wkcStart:]) {
				t.Fatalf("packet %x split at %d, want %d", packet, len(wrapped), wkcStart)
			}
		}
	}
	if split < 1000 {
		t.Errorf("only %d packets split", split)
	}
}

// Seals and opens random data packets of every size, key id, peer id and
// packet id, and refuses exactly the damaged ones the reference refuses.
func TestOpenVpnDataChannelMatchesReference(t *testing.T) {
	r := newOvpnParityRand(t)
	accepted, refused := 0, 0
	for i := range 4000 {
		material := r.bytes(256)
		keyId := byte(r.IntN(8))
		size := i
		switch {
		case i == 0:
			size = 65535
		case 1600 <= i:
			size = r.IntN(80)
		}
		plaintext := r.bytes(size)
		// more than 24 bits: only the low 24 go on the wire
		peerId := r.Uint32()
		packetId := []uint32{1, 2, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xf0000000, 1 + r.Uint32N(0xf0000000)}[r.IntN(8)]
		server, client := newOvpnParityDataKeys(t, keyId, material)
		// the client sends with the first half of the material, the server
		// with the second
		for _, side := range []struct {
			sender   *ovpnDataKey
			receiver *ovpnDataKey
			key      []byte
		}{{client, server, material[:128]}, {server, client, material[128:]}} {
			want := ovpnReferenceSealData(side.key, keyId, peerId, packetId, plaintext)
			side.sender.sendPacketId.Store(packetId - 1)
			// after what the caller already wrote, with and without room
			prefix := r.bytes(r.IntN(5))
			dst := append(make([]byte, 0, len(prefix)+r.IntN(2*(len(plaintext)+64))), prefix...)
			sealed, ok := side.sender.seal(dst, peerId, plaintext)
			if !ok || !bytes.Equal(sealed, append(bytes.Clone(prefix), want...)) {
				t.Fatalf("material %x key id %d peer id %d packet id %d plaintext %x: seal = %x %t, want %x after %x",
					material, keyId, peerId, packetId, plaintext, sealed, ok, want, prefix)
			}
			// the damaged ones first: opening the good one uses its packet id
			for _, b := range [][]byte{r.damage(want), want[:r.IntN(min(len(want), 30))], want} {
				wantPlaintext, wantOk := ovpnReferenceOpenData(side.key, b)
				got, err := side.receiver.open(bytes.Clone(b))
				if (err == nil) != wantOk {
					t.Fatalf("material %x packet %x: open err = %v, the reference accepts = %t", material, b, err, wantOk)
				}
				if !wantOk {
					refused++
					continue
				}
				accepted++
				if !bytes.Equal(got, wantPlaintext) {
					t.Fatalf("material %x packet %x: open = %x, want %x", material, b, got, wantPlaintext)
				}
			}
		}
	}
	// about 8000 authentic packets, fewer once the bridge refuses an empty
	// payload as openvpn does
	if accepted < 7000 || refused < 8000 {
		t.Errorf("%d accepted and %d refused", accepted, refused)
	}
	for _, size := range []int{0, 128, 255, 257} {
		if _, err := newOvpnDataKey(0, make([]byte, size), time.Now()); err == nil {
			t.Errorf("key material of %d bytes was taken", size)
		}
	}
}

// A key seals packet ids 1 to 0xf0000000, each once, and nothing after them:
// another packet would come near reusing a nonce.
func TestOpenVpnDataChannelPacketIdsEnd(t *testing.T) {
	material := newOvpnParityRand(t).bytes(256)
	server, _ := newOvpnParityDataKeys(t, 3, material)
	for _, c := range []struct {
		last uint32
		next uint32
	}{{0, 1}, {1, 2}, {0xeffffffe, 0xefffffff}, {0xefffffff, 0xf0000000}} {
		server.sendPacketId.Store(c.last)
		packet, ok := server.seal(nil, 7, []byte("packet"))
		if want := ovpnReferenceSealData(material[128:], 3, 7, c.next, []byte("packet")); !ok || !bytes.Equal(packet, want) {
			t.Errorf("after packet id %#x: %x %t, want %x", c.last, packet, ok, want)
		}
	}
	for _, last := range []uint32{0xf0000000, 0xf0000001, math.MaxUint32 - 1, math.MaxUint32} {
		server.sendPacketId.Store(last)
		if packet, ok := server.seal([]byte{1, 2}, 7, []byte("packet")); ok || !bytes.Equal(packet, []byte{1, 2}) {
			t.Errorf("after packet id %#x: sealed %x", last, packet)
		}
	}
}

// The replay window accepts what WireGuard's filter accepts, except ids 256 or
// more below the highest: WireGuard's window is longer.
func TestOpenVpnReplayWindowMatchesWireGuard(t *testing.T) {
	r := newOvpnParityRand(t)
	accepted, replayed, old := 0, 0, 0
	for range 400 {
		var window ovpnReplayWindow
		var filter replay.Filter
		// the control channel's ids have the time in the high 32 bits
		highest := uint64(r.Uint32())
		if r.IntN(2) == 0 {
			highest |= uint64(r.Uint32()) << 32
		}
		highest += 1 << 14
		for j := range 500 {
			id := highest
			switch n := r.IntN(10); {
			case j == 0:
			case n < 3:
				id += uint64(1 + r.IntN(3))
			case n == 3:
				// word boundaries of the window, and past it
				id += uint64([]int{63, 64, 65, 127, 128, 129, 191, 192, 193, 255, 256, 257, 1000, 1 << 13}[r.IntN(14)])
			case n == 4 && r.IntN(20) == 0:
				id += 1 << 33
			case n < 8:
				id -= uint64(r.IntN(300))
			case n == 8:
				id -= uint64([]int{1, 63, 64, 65, 127, 128, 192, 254, 255, 256, 257}[r.IntN(11)])
			}
			inWindow := highest < id || highest-id < 256
			// an id below the window does not reach the filter, which would
			// take it
			want := inWindow && filter.ValidateCounter(id, math.MaxUint64)
			if got := window.accept(id); got != want {
				t.Fatalf("id %#x with highest %#x: accepted %t, want %t", id, highest, got, want)
			}
			switch {
			case want:
				accepted++
			case inWindow:
				replayed++
			default:
				old++
			}
			highest = max(highest, id)
		}
	}
	if accepted < 1000 || replayed < 1000 || old < 1000 {
		t.Errorf("%d accepted, %d replayed and %d too old", accepted, replayed, old)
	}
}

// ---- where the bridge differed ----

// A session of the bridge whose tls-crypt and data channel keys are all zeros,
// which is what the packets of the tests below are made with.
func newOvpnParityZeroKeySession(t testing.TB) *ovpnSession {
	t.Helper()
	tlsCrypt, _ := newOvpnParityKeys(t, make([]byte, 256))
	dataKey, _ := newOvpnParityDataKeys(t, 0, make([]byte, 256))
	session := &ovpnSession{
		proxy:           &OpenVpnProxy{},
		tlsCrypt:        tlsCrypt,
		clientSessionId: ovpnSessionId{1, 1, 1, 1, 1, 1, 1, 1},
	}
	session.dataKeys.Store(&ovpnDataKeys{primary: dataKey})
	return session
}

// Packet ids start at 1. openvpn 2.6.19 refuses an authentic packet with id 0
// on both channels: "AEAD Decrypt error: bad packet ID (may be a replay): [ #0
// ]" and "tls-crypt unwrap error: bad packet ID (may be a replay): [ #0 / time
// = ... ]". So does the bridge, which took one once before
// fix/openvpn-packet-id-1219. Only a peer that holds the session's keys can
// make such a packet, and neither the bridge nor openvpn sends one.
func TestOpenVpnPacketIdZeroMatchesOpenVpn(t *testing.T) {
	zeroKey := make([]byte, 128)
	session := newOvpnParityZeroKeySession(t)

	// a keepalive ping with packet id 0, and the same with id 1, which both take
	data := mustHex(t, "4800000100000000373a251679287d86d724d806937686b7e4bf3bce297edfa500a3e8d922ec5a50")
	ping := mustHex(t, "2a187bf3641eb4cb07ed2d0a981fc748")
	if want := ovpnReferenceSealData(zeroKey, 0, 1, 0, ping); !bytes.Equal(data, want) {
		t.Fatalf("the data packet is not authentic: the reference seals %x", want)
	}
	if err := session.receiveData(bytes.Clone(data), time.Now()); (err == nil) != ovpnBridgeTakesPacketIdZero {
		t.Errorf("data packet id 0: %v, want taken = %t", err, ovpnBridgeTakesPacketIdZero)
	}
	if err := session.receiveData(bytes.Clone(data), time.Now()); err == nil {
		t.Errorf("data packet id 0 was taken twice")
	}
	if err := session.receiveData(ovpnReferenceSealData(zeroKey, 0, 1, 1, ping), time.Now()); err != nil {
		t.Errorf("data packet id 1: %v", err)
	}

	// a P_ACK_V1 with packet id 0 and time 1, and the same with id 1
	control := mustHex(t, `28010101010101010100000000000000017ebe4cbdd333a535ae93cbeae8e2cb
		ac8519fbce0dbb525362c7d77a404fc7cce5c1c88349d9622cce20b92bb2`)
	ack := mustHex(t, "01000000000202020202020202")
	header := mustHex(t, "2801010101010101010000000000000001")
	if want := ovpnReferenceWrap(zeroKey, header, ack); !bytes.Equal(control, want) {
		t.Fatalf("the control packet is not authentic: the reference wraps %x", want)
	}
	if _, _, err := session.unwrapControl(control); (err == nil) != ovpnBridgeTakesPacketIdZero {
		t.Errorf("control packet id 0: %v, want taken = %t", err, ovpnBridgeTakesPacketIdZero)
	}
	if _, _, err := session.unwrapControl(control); err == nil {
		t.Errorf("control packet id 0 was taken twice")
	}
	header[12] = 1
	if _, cleartext, err := session.unwrapControl(ovpnReferenceWrap(zeroKey, header, ack)); err != nil || !bytes.Equal(cleartext, ack) {
		t.Errorf("control packet id 1: %x %v", cleartext, err)
	}
}

// openvpn 2.6.19 refuses an authentic data packet with nothing in it: "AEAD
// Decrypt error: missing payload". So does the bridge, and counts nothing.
// Before fix/openvpn-packet-id-1219 it took one and counted it as a packet
// from the client, which kept the session alive as a ping does. Only a peer
// that holds the session's keys can make one, and the bridge sends none.
func TestOpenVpnEmptyDataPayloadMatchesOpenVpn(t *testing.T) {
	zeroKey := make([]byte, 128)
	session := newOvpnParityZeroKeySession(t)
	empty := mustHex(t, "4800000100000001d00576a739a7c770283c323b4f386c71")
	if want := ovpnReferenceSealData(zeroKey, 0, 1, 1, nil); !bytes.Equal(empty, want) {
		t.Fatalf("the packet is not authentic: the reference seals %x", want)
	}
	received := session.proxy.packetsFromClient.Load()
	err := session.receiveData(empty, time.Now())
	if (err == nil) != ovpnBridgeTakesEmptyDataPayload {
		t.Errorf("an empty payload: %v, want taken = %t", err, ovpnBridgeTakesEmptyDataPayload)
	}
	if counted := session.proxy.packetsFromClient.Load() != received; counted != ovpnBridgeTakesEmptyDataPayload {
		t.Errorf("an empty payload: counted = %t, want %t", counted, ovpnBridgeTakesEmptyDataPayload)
	}
	// one byte is a payload
	if err := session.receiveData(ovpnReferenceSealData(zeroKey, 0, 1, 2, []byte{0}), time.Now()); err != nil {
		t.Errorf("a payload of one byte: %v", err)
	}
}

// ---- the whole path ----

// A client of the bridge made of crypto/tls and the reference functions: the
// control channel of one key id over udp, as a net.Conn for the TLS session.
// The loopback loses nothing, so it acks and never resends.
type ovpnReferenceClient struct {
	net.Conn
	// client to server, and server to client
	sendKey    []byte
	receiveKey []byte
	wkc        []byte
	sessionId  []byte

	stateLock       sync.Mutex
	serverSessionId []byte
	nextPacketId    uint32
	nextMessageId   uint32

	// the receive side, used by one reader
	expectedMessageId uint32
	early             map[uint32][]byte
	received          []byte
	data              [][]byte
}

// Sends one control packet; nil payload with an ack sends P_ACK_V1.
func (self *ovpnReferenceClient) sendControl(opcode byte, acks []uint32, payload []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nextPacketId++
	header := append([]byte{opcode << 3}, self.sessionId...)
	header = binary.BigEndian.AppendUint32(header, self.nextPacketId)
	header = binary.BigEndian.AppendUint32(header, 1700000000)
	cleartext := []byte{byte(len(acks))}
	for _, ack := range acks {
		cleartext = binary.BigEndian.AppendUint32(cleartext, ack)
	}
	if 0 < len(acks) {
		cleartext = append(cleartext, self.serverSessionId...)
	}
	if opcode != 5 {
		cleartext = binary.BigEndian.AppendUint32(cleartext, self.nextMessageId)
		cleartext = append(cleartext, payload...)
		self.nextMessageId++
	}
	packet := ovpnReferenceWrap(self.sendKey, header, cleartext)
	if opcode == 10 {
		packet = append(packet, self.wkc...)
	}
	_, err := self.Conn.Write(packet)
	return err
}

// Receives one datagram: a data packet is kept, a control packet is
// authenticated, acked and put in order. It returns the opcode.
func (self *ovpnReferenceClient) receive() (byte, error) {
	b := make([]byte, 4096)
	n, err := self.Conn.Read(b)
	if err != nil {
		return 0, err
	}
	b = b[:n]
	opcode := b[0] >> 3
	if opcode == 9 {
		self.data = append(self.data, b)
		return opcode, nil
	}
	cleartext, ok := ovpnReferenceUnwrap(self.receiveKey, b)
	if !ok {
		return opcode, fmt.Errorf("the server's control packet %x does not authenticate", b)
	}
	self.stateLock.Lock()
	self.serverSessionId = bytes.Clone(b[1:9])
	self.stateLock.Unlock()
	if ackCount := int(cleartext[0]); 0 < ackCount {
		if sessionId := cleartext[1+4*ackCount:][:8]; !bytes.Equal(sessionId, self.sessionId) {
			return opcode, fmt.Errorf("the server acked session %x, not %x", sessionId, self.sessionId)
		}
		cleartext = cleartext[1+4*ackCount+8:]
	} else {
		cleartext = cleartext[1:]
	}
	if opcode == 5 {
		return opcode, nil
	}
	messageId := binary.BigEndian.Uint32(cleartext)
	if self.expectedMessageId <= messageId {
		self.early[messageId] = cleartext[4:]
	}
	for {
		payload, ok := self.early[self.expectedMessageId]
		if !ok {
			break
		}
		delete(self.early, self.expectedMessageId)
		self.expectedMessageId++
		self.received = append(self.received, payload...)
	}
	return opcode, self.sendControl(5, []uint32{messageId}, nil)
}

func (self *ovpnReferenceClient) Read(b []byte) (int, error) {
	for len(self.received) == 0 {
		if _, err := self.receive(); err != nil {
			return 0, err
		}
	}
	n := copy(b, self.received)
	self.received = self.received[n:]
	return n, nil
}

func (self *ovpnReferenceClient) Write(b []byte) (int, error) {
	for start := 0; start < len(b); start += 1000 {
		if err := self.sendControl(4, nil, b[start:min(len(b), start+1000)]); err != nil {
			return start, err
		}
	}
	return len(b), nil
}

// A reference client of the profile over udp, its reset answered by the
// bridge, and its TLS session over the control channel, not yet handshaken.
// The session offers the key exchange groups, or crypto/tls's defaults when
// there are none. The socket closes with the test.
func newOvpnReferenceClient(t testing.TB, bridge *ovpnTestBridge, profile *OpenVpnIssuedProfile, curvePreferences []tls.CurveID) (*ovpnReferenceClient, *tls.Conn) {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bridge.udpPort})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	clientKey := ovpnPemBytes(t, profile.TlsCryptV2KeyPem)
	client := &ovpnReferenceClient{
		Conn:       conn,
		sendKey:    clientKey[128:256],
		receiveKey: clientKey[0:128],
		wkc:        clientKey[256:],
		sessionId:  newOvpnParityRand(t).bytes(8),
		early:      map[uint32][]byte{},
	}
	if err := client.sendControl(10, nil, nil); err != nil {
		t.Fatal(err)
	}
	if opcode, err := client.receive(); err != nil || opcode != 8 {
		t.Fatalf("the reset was answered with opcode %d: %v", opcode, err)
	}

	certificate, err := tls.X509KeyPair([]byte(profile.ClientCertPem), []byte(profile.ClientKeyPem))
	if err != nil {
		t.Fatal(err)
	}
	serverCas := x509.NewCertPool()
	serverCas.AppendCertsFromPEM([]byte(profile.CaCertPem))
	tlsConn := tls.Client(client, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{certificate},
		RootCAs:          serverCas,
		ServerName:       OpenVpnServerName,
		CurvePreferences: curvePreferences,
	})
	return client, tlsConn
}

// Runs a whole session of the bridge against a client that shares no crypto
// with it: the wrapped client key and reset, TLS over tls-crypt, the exported
// data keys, and an echo through the tunnel. The bridge's own choice of
// exporter label, key length and directions is what the client has to match.
func TestOpenVpnSessionMatchesReferenceClient(t *testing.T) {
	pki := newOvpnTestPki(t, OpenVpnProfileTls{})
	bridge := newOvpnTestBridge(t, pki, "127.0.0.1", nil)
	tun := newOvpnTestTun()
	profile := bridge.addProfile(t, pki, OpenVpnTransportUdp, "proxy-reference", tun)

	client, tlsConn := newOvpnReferenceClient(t, bridge, profile, nil)
	conn := client.Conn
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	// key method 2: zeros, the method, the unused key source, then the
	// options, no username or password, and the peer info
	text := func(b []byte, s string) []byte {
		b = binary.BigEndian.AppendUint16(b, uint16(len(s)+1))
		return append(append(b, s...), 0)
	}
	message := append([]byte{0, 0, 0, 0, 2}, make([]byte, 48+32+32)...)
	message = text(message, "V4,dev-type tun,link-mtu 1521,tun-mtu 1500,proto UDPv4,tls-client")
	message = append(message, 0, 0, 0, 0)
	message = text(message, "IV_VER=2.6.19\nIV_PROTO=990\nIV_CIPHERS=AES-256-GCM\n")
	if _, err := tlsConn.Write(message); err != nil {
		t.Fatal(err)
	}
	// the server's key method: 5 bytes, two randoms, and four strings
	if _, err := io.ReadFull(tlsConn, make([]byte, 5+64)); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		var length [2]byte
		if _, err := io.ReadFull(tlsConn, length[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(tlsConn, make([]byte, binary.BigEndian.Uint16(length[:]))); err != nil {
			t.Fatal(err)
		}
	}
	reply := []byte{}
	for !bytes.HasSuffix(reply, []byte{0}) {
		b := make([]byte, 2048)
		n, err := tlsConn.Read(b)
		if err != nil {
			t.Fatalf("after %q: %v", reply, err)
		}
		reply = append(reply, b[:n]...)
	}
	options := map[string]string{}
	for option := range strings.SplitSeq(strings.TrimRight(string(reply), "\x00"), ",") {
		name, value, _ := strings.Cut(option, " ")
		options[name] = value
	}
	if _, ok := options["PUSH_REPLY"]; !ok || options["cipher"] != "AES-256-GCM" {
		t.Fatalf("push reply %q", reply)
	}
	peerId, err := strconv.ParseUint(options["peer-id"], 10, 24)
	if err != nil {
		t.Fatal(err)
	}
	address, _, _ := strings.Cut(options["ifconfig"], " ")
	tunnelAddr, err := netip.ParseAddr(address)
	if err != nil {
		t.Fatal(err)
	}

	state := tlsConn.ConnectionState()
	material, err := state.ExportKeyingMaterial("EXPORTER-OpenVPN-datakeys", nil, 256)
	if err != nil {
		t.Fatal(err)
	}
	// an echo request from the tunnel's address, which the device answers
	request := []byte{0x45, 0, 0, 28 + 32, 0, 1, 0, 0, 64, 1, 0, 0}
	request = append(request, tunnelAddr.AsSlice()...)
	request = append(request, 192, 0, 2, 1, 8, 0, 0, 0, 0, 1, 0, 1)
	request = append(request, bytes.Repeat([]byte{0x5a}, 32)...)
	binary.BigEndian.PutUint16(request[22:24], ovpnTestChecksum(request[20:]))
	binary.BigEndian.PutUint16(request[10:12], ovpnTestChecksum(request[:20]))
	want := ovpnTestEchoReply(request)
	if _, err := conn.Write(ovpnReferenceSealData(material[:128], 0, uint32(peerId), 1, request)); err != nil {
		t.Fatal(err)
	}
	for {
		for _, packet := range client.data {
			plaintext, ok := ovpnReferenceOpenData(material[128:], packet)
			if !ok {
				t.Fatalf("the server's data packet %x does not open", packet)
			}
			if gotPeerId := binary.BigEndian.Uint32(packet) & 0xffffff; packet[0] != 9<<3 || uint64(gotPeerId) != peerId {
				t.Fatalf("the server's data packet has header %x, want peer id %d", packet[:4], peerId)
			}
			if bytes.Equal(plaintext, want) {
				return
			}
		}
		client.data = nil
		if _, err := client.receive(); err != nil {
			t.Fatalf("no echo reply: %v (stats %+v)", err, bridge.proxy.Stats())
		}
	}
}
