package proxy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
)

// tls-crypt (OpenVPN tls_crypt.c): every control packet is authenticated with
// HMAC-SHA256 and encrypted with AES-256-CTR, using the tag's first 16 bytes as
// the counter block. tls-crypt-v2 gives each client a key of its own (Kc),
// which the client sends with its first packet wrapped by the server key
// (WKc), with metadata the server reads when it unwraps it.

const (
	ovpnTlsCryptTagSize      = 32
	ovpnTlsCryptPacketIdSize = 8 // packet id and net time
	// opcode, session id, packet id and net time
	ovpnTlsCryptHeaderSize = 1 + ovpnSessionIdSize + ovpnTlsCryptPacketIdSize
	ovpnTlsCryptOverhead   = ovpnTlsCryptHeaderSize + ovpnTlsCryptTagSize

	// one OpenVPN `struct key`: 64 bytes of cipher key and 64 of hmac key
	ovpnStaticKeySize = 128
	// Kc, two such keys
	OpenVpnTlsCryptV2ClientKeySize = 2 * ovpnStaticKeySize
	OpenVpnTlsCryptV2ServerKeySize = ovpnStaticKeySize
	ovpnTlsCryptV2MaxWkcSize       = 1024
	// what metadata fits in a WKc
	OpenVpnTlsCryptV2MaxMetadataSize = ovpnTlsCryptV2MaxWkcSize - (OpenVpnTlsCryptV2ClientKeySize + ovpnTlsCryptTagSize + 2)

	ovpnTlsCryptV2ClientPemType = "OpenVPN tls-crypt-v2 client key"
	ovpnTlsCryptV2ServerPemType = "OpenVPN tls-crypt-v2 server key"

	// The metadata types OpenVPN defines. The server reads only user
	// metadata: the type byte followed by what the key's issuer put there.
	OpenVpnTlsCryptV2MetadataTypeUser      = 0x00
	OpenVpnTlsCryptV2MetadataTypeTimestamp = 0x01
)

var (
	errOvpnTlsCryptAuth       = errors.New("tls-crypt authentication failed")
	errOvpnTlsCryptV2Wkc      = errors.New("tls-crypt-v2 wrapped client key invalid")
	errOvpnTlsCryptV2WkcAuth  = errors.New("tls-crypt-v2 wrapped client key authentication failed")
	errOvpnTlsCryptV2Metadata = errors.New("tls-crypt-v2 metadata too large")
)

// One direction of tls-crypt: an AES-256 key and an HMAC-SHA256 key.
type ovpnTlsCryptDirection struct {
	block   cipher.Block
	hmacKey [32]byte
}

func newOvpnTlsCryptDirection(key []byte) (*ovpnTlsCryptDirection, error) {
	if len(key) != ovpnStaticKeySize {
		return nil, fmt.Errorf("tls-crypt key is %d bytes, want %d", len(key), ovpnStaticKeySize)
	}
	// the cipher key is the first 32 of the key's 64 cipher bytes, the hmac
	// key the first 32 of its 64 hmac bytes
	block, err := aes.NewCipher(key[0:32])
	if err != nil {
		return nil, err
	}
	d := &ovpnTlsCryptDirection{block: block}
	copy(d.hmacKey[:], key[64:96])
	return d, nil
}

func (self *ovpnTlsCryptDirection) mac() hash.Hash {
	return hmac.New(sha256.New, self.hmacKey[:])
}

// The tls-crypt keys of one session, as the server holds them: it sends with
// the first key of Kc and receives with the second (OpenVPN's
// KEY_DIRECTION_NORMAL on the server). A client holds them the other way.
type ovpnTlsCryptKeys struct {
	send    *ovpnTlsCryptDirection
	receive *ovpnTlsCryptDirection
}

func newOvpnTlsCryptKeys(kc []byte, server bool) (*ovpnTlsCryptKeys, error) {
	if len(kc) != OpenVpnTlsCryptV2ClientKeySize {
		return nil, fmt.Errorf("tls-crypt-v2 client key is %d bytes, want %d", len(kc), OpenVpnTlsCryptV2ClientKeySize)
	}
	first, err := newOvpnTlsCryptDirection(kc[:ovpnStaticKeySize])
	if err != nil {
		return nil, err
	}
	second, err := newOvpnTlsCryptDirection(kc[ovpnStaticKeySize:])
	if err != nil {
		return nil, err
	}
	if server {
		return &ovpnTlsCryptKeys{send: first, receive: second}, nil
	}
	return &ovpnTlsCryptKeys{send: second, receive: first}, nil
}

// The header fields tls-crypt authenticates in the clear.
type ovpnTlsCryptHeader struct {
	header    byte
	sessionId ovpnSessionId
	packetId  uint32
	netTime   uint32
}

// Wraps one control packet: the clear header, the tag, then the encrypted
// cleartext.
func (self *ovpnTlsCryptKeys) wrap(h ovpnTlsCryptHeader, cleartext []byte) []byte {
	out := make([]byte, ovpnTlsCryptHeaderSize, ovpnTlsCryptOverhead+len(cleartext))
	out[0] = h.header
	copy(out[1:9], h.sessionId[:])
	binary.BigEndian.PutUint32(out[9:13], h.packetId)
	binary.BigEndian.PutUint32(out[13:17], h.netTime)

	mac := self.send.mac()
	mac.Write(out[:ovpnTlsCryptHeaderSize])
	mac.Write(cleartext)
	out = mac.Sum(out)
	tag := out[ovpnTlsCryptHeaderSize:ovpnTlsCryptOverhead]

	ciphertext := out[ovpnTlsCryptOverhead : ovpnTlsCryptOverhead+len(cleartext)]
	cipher.NewCTR(self.send.block, tag[:aes.BlockSize]).XORKeyStream(ciphertext, cleartext)
	return out[:ovpnTlsCryptOverhead+len(cleartext)]
}

// Unwraps one control packet, without its WKc. The returned cleartext is new.
func (self *ovpnTlsCryptKeys) unwrap(packet []byte) (ovpnTlsCryptHeader, []byte, error) {
	var h ovpnTlsCryptHeader
	if len(packet) < ovpnTlsCryptOverhead {
		return h, nil, errOvpnShortPacket
	}
	h.header = packet[0]
	copy(h.sessionId[:], packet[1:9])
	h.packetId = binary.BigEndian.Uint32(packet[9:13])
	h.netTime = binary.BigEndian.Uint32(packet[13:17])
	tag := packet[ovpnTlsCryptHeaderSize:ovpnTlsCryptOverhead]
	ciphertext := packet[ovpnTlsCryptOverhead:]

	cleartext := make([]byte, len(ciphertext))
	cipher.NewCTR(self.receive.block, tag[:aes.BlockSize]).XORKeyStream(cleartext, ciphertext)

	mac := self.receive.mac()
	mac.Write(packet[:ovpnTlsCryptHeaderSize])
	mac.Write(cleartext)
	if !hmac.Equal(mac.Sum(nil), tag) {
		clear(cleartext)
		return h, nil, errOvpnTlsCryptAuth
	}
	if h.packetId == 0 {
		clear(cleartext)
		return h, nil, errOvpnPacketIdZero
	}
	return h, cleartext, nil
}

// A tls-crypt-v2 server key: the AES-256 key (Ke) and HMAC-SHA256 key (Ka)
// that wrap every client key. Both the issuer of client keys and the server
// hold it.
type OpenVpnTlsCryptV2ServerKey struct {
	raw [OpenVpnTlsCryptV2ServerKeySize]byte
	ke  cipher.Block
	ka  [32]byte
}

func newOvpnTlsCryptV2ServerKey(raw []byte) (*OpenVpnTlsCryptV2ServerKey, error) {
	if len(raw) != OpenVpnTlsCryptV2ServerKeySize {
		return nil, fmt.Errorf("tls-crypt-v2 server key is %d bytes, want %d", len(raw), OpenVpnTlsCryptV2ServerKeySize)
	}
	k := &OpenVpnTlsCryptV2ServerKey{}
	copy(k.raw[:], raw)
	block, err := aes.NewCipher(k.raw[0:32])
	if err != nil {
		return nil, err
	}
	k.ke = block
	copy(k.ka[:], k.raw[64:96])
	return k, nil
}

// Generates a new tls-crypt-v2 server key.
func GenerateOpenVpnTlsCryptV2ServerKey() (*OpenVpnTlsCryptV2ServerKey, error) {
	var raw [OpenVpnTlsCryptV2ServerKeySize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	return newOvpnTlsCryptV2ServerKey(raw[:])
}

// Reads a server key in the PEM form `openvpn --genkey tls-crypt-v2-server`
// writes.
func ParseOpenVpnTlsCryptV2ServerKeyPem(pemBytes []byte) (*OpenVpnTlsCryptV2ServerKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != ovpnTlsCryptV2ServerPemType {
		return nil, fmt.Errorf("not a PEM %q block", ovpnTlsCryptV2ServerPemType)
	}
	return newOvpnTlsCryptV2ServerKey(block.Bytes)
}

// The key in the PEM form openvpn reads.
func (self *OpenVpnTlsCryptV2ServerKey) Pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: ovpnTlsCryptV2ServerPemType, Bytes: self.raw[:]})
}

// A fingerprint of the key that does not reveal it: the first 8 bytes of the
// SHA-256 of a fixed label under the hmac key, in hex. Two holders of the same
// key compute the same fingerprint.
func (self *OpenVpnTlsCryptV2ServerKey) Fingerprint() string {
	mac := hmac.New(sha256.New, self.ka[:])
	mac.Write([]byte("urnetwork openvpn tls-crypt-v2 server key fingerprint"))
	return fmt.Sprintf("%x", mac.Sum(nil)[:8])
}

func (self *OpenVpnTlsCryptV2ServerKey) tag(netLen uint16, kc []byte, metadata []byte) []byte {
	mac := hmac.New(sha256.New, self.ka[:])
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], netLen)
	mac.Write(l[:])
	mac.Write(kc)
	mac.Write(metadata)
	return mac.Sum(nil)
}

// Wraps a client key with its metadata: WKc = T || AES-256-CTR(Ke, T, Kc ||
// metadata) || len, with T = HMAC-SHA256(Ka, len || Kc || metadata) and len the
// whole WKc's length in network order.
func (self *OpenVpnTlsCryptV2ServerKey) WrapClientKey(kc []byte, metadata []byte) ([]byte, error) {
	if len(kc) != OpenVpnTlsCryptV2ClientKeySize {
		return nil, fmt.Errorf("tls-crypt-v2 client key is %d bytes, want %d", len(kc), OpenVpnTlsCryptV2ClientKeySize)
	}
	if OpenVpnTlsCryptV2MaxMetadataSize < len(metadata) {
		return nil, errOvpnTlsCryptV2Metadata
	}
	wkcLen := ovpnTlsCryptTagSize + len(kc) + len(metadata) + 2
	tag := self.tag(uint16(wkcLen), kc, metadata)
	wkc := make([]byte, 0, wkcLen)
	wkc = append(wkc, tag...)
	plaintext := make([]byte, 0, len(kc)+len(metadata))
	plaintext = append(plaintext, kc...)
	plaintext = append(plaintext, metadata...)
	ciphertext := make([]byte, len(plaintext))
	cipher.NewCTR(self.ke, tag[:aes.BlockSize]).XORKeyStream(ciphertext, plaintext)
	clear(plaintext)
	wkc = append(wkc, ciphertext...)
	wkc = binary.BigEndian.AppendUint16(wkc, uint16(wkcLen))
	return wkc, nil
}

// Unwraps a WKc into the client key and its metadata.
func (self *OpenVpnTlsCryptV2ServerKey) UnwrapClientKey(wkc []byte) (kc []byte, metadata []byte, err error) {
	if len(wkc) < ovpnTlsCryptTagSize+OpenVpnTlsCryptV2ClientKeySize+2 || ovpnTlsCryptV2MaxWkcSize < len(wkc) {
		return nil, nil, errOvpnTlsCryptV2Wkc
	}
	netLen := binary.BigEndian.Uint16(wkc[len(wkc)-2:])
	if int(netLen) != len(wkc) {
		return nil, nil, errOvpnTlsCryptV2Wkc
	}
	tag := wkc[:ovpnTlsCryptTagSize]
	ciphertext := wkc[ovpnTlsCryptTagSize : len(wkc)-2]
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCTR(self.ke, tag[:aes.BlockSize]).XORKeyStream(plaintext, ciphertext)
	if !hmac.Equal(self.tag(netLen, plaintext[:OpenVpnTlsCryptV2ClientKeySize], plaintext[OpenVpnTlsCryptV2ClientKeySize:]), tag) {
		clear(plaintext)
		return nil, nil, errOvpnTlsCryptV2WkcAuth
	}
	return plaintext[:OpenVpnTlsCryptV2ClientKeySize:OpenVpnTlsCryptV2ClientKeySize], plaintext[OpenVpnTlsCryptV2ClientKeySize:], nil
}

// Makes a new client key with the metadata and returns it in the PEM form an
// OpenVPN client reads (`<tls-crypt-v2>`): Kc followed by WKc. Metadata starts
// with its type byte (OpenVpnTlsCryptV2MetadataTypeUser).
func (self *OpenVpnTlsCryptV2ServerKey) GenerateClientKeyPem(metadata []byte) ([]byte, error) {
	kc := make([]byte, OpenVpnTlsCryptV2ClientKeySize)
	if _, err := rand.Read(kc); err != nil {
		return nil, err
	}
	defer clear(kc)
	wkc, err := self.WrapClientKey(kc, metadata)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, len(kc)+len(wkc))
	b = append(b, kc...)
	b = append(b, wkc...)
	defer clear(b)
	return pem.EncodeToMemory(&pem.Block{Type: ovpnTlsCryptV2ClientPemType, Bytes: b}), nil
}

// Reads a client key PEM into Kc and WKc, as a client does.
func ParseOpenVpnTlsCryptV2ClientKeyPem(pemBytes []byte) (kc []byte, wkc []byte, err error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != ovpnTlsCryptV2ClientPemType {
		return nil, nil, fmt.Errorf("not a PEM %q block", ovpnTlsCryptV2ClientPemType)
	}
	if len(block.Bytes) < OpenVpnTlsCryptV2ClientKeySize+ovpnTlsCryptTagSize+OpenVpnTlsCryptV2ClientKeySize+2 {
		return nil, nil, errOvpnTlsCryptV2Wkc
	}
	return block.Bytes[:OpenVpnTlsCryptV2ClientKeySize], block.Bytes[OpenVpnTlsCryptV2ClientKeySize:], nil
}

// Splits a P_CONTROL_HARD_RESET_CLIENT_V3 or P_CONTROL_WKC_V1 packet into the
// tls-crypt packet and the WKc appended to it, whose length is the packet's
// last two bytes.
func splitOvpnWkc(packet []byte) (wrapped []byte, wkc []byte, err error) {
	if len(packet) < 1+2 {
		return nil, nil, errOvpnShortPacket
	}
	wkcLen := int(binary.BigEndian.Uint16(packet[len(packet)-2:]))
	if wkcLen < ovpnTlsCryptTagSize+OpenVpnTlsCryptV2ClientKeySize+2 || ovpnTlsCryptV2MaxWkcSize < wkcLen {
		return nil, nil, errOvpnTlsCryptV2Wkc
	}
	if len(packet)-wkcLen < ovpnTlsCryptOverhead {
		return nil, nil, errOvpnShortPacket
	}
	return packet[:len(packet)-wkcLen], packet[len(packet)-wkcLen:], nil
}
