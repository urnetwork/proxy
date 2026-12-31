package proxy

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect/v2026"
)

// One client session of the OpenVPN bridge (openvpn.go): its control channel
// (tls-crypt-v2, the reliability layer, TLS 1.3 and key method 2) and its data
// channel (P_DATA_V2 with AES-256-GCM). The session runs one TLS session per
// key id: key 0 from the client's hard reset, and one for each soft reset the
// client starts to renegotiate. The server never starts one.

const (
	// TLS bytes in one control packet. With the tls-crypt overhead, the
	// acks and the ip and udp headers a control datagram stays near 1200
	// bytes, under OpenVPN's 1250 byte tls-mtu.
	ovpnControlMaxPayload = 1100
	// messages in flight on each key id; OpenVPN's sender keeps 6
	ovpnSendWindow = 6
	// messages ahead of the next expected one the receiver keeps
	ovpnReceiveWindow = 12
	// the largest client key method message, and a control message
	ovpnMaxKeyMethodSize = 8 * 1024
	ovpnMaxControlString = 2 * 1024

	ovpnEkmDataKeysLabel = "EXPORTER-OpenVPN-datakeys"
	ovpnKeyMaterialSize  = 2 * ovpnStaticKeySize
	ovpnImplicitIvSize   = 8

	// IV_PROTO bits a client announces (OpenVPN ssl.h)
	ovpnIvProtoDataV2       = 1 << 1
	ovpnIvProtoRequestPush  = 1 << 2
	ovpnIvProtoTlsKeyExport = 1 << 3
	ovpnIvProtoDnsOption    = 1 << 6
	ovpnIvProtoCcExitNotify = 1 << 7
)

// The one data cipher the bridge accepts.
const OpenVpnDataCipher = "AES-256-GCM"

var (
	errOvpnSessionClosed = errors.New("openvpn session closed")
	errOvpnReplay        = errors.New("openvpn packet replayed")
)

// A sliding replay window over increasing packet ids: an id is accepted once,
// and only if it is above the highest seen or within the window below it.
type ovpnReplayWindow struct {
	highest uint64
	// bit i set: highest-i was seen
	seen [4]uint64
	any  bool
}

const ovpnReplayWindowSize = 256

func (self *ovpnReplayWindow) accept(id uint64) bool {
	if !self.any {
		self.any = true
		self.highest = id
		self.seen = [4]uint64{1}
		return true
	}
	if self.highest < id {
		shift := id - self.highest
		if ovpnReplayWindowSize <= shift {
			self.seen = [4]uint64{}
		} else {
			self.shift(uint(shift))
		}
		self.highest = id
		self.seen[0] |= 1
		return true
	}
	behind := self.highest - id
	if ovpnReplayWindowSize <= behind {
		return false
	}
	word, bit := behind/64, behind%64
	if self.seen[word]&(1<<bit) != 0 {
		return false
	}
	self.seen[word] |= 1 << bit
	return true
}

func (self *ovpnReplayWindow) shift(n uint) {
	for ; 64 <= n; n -= 64 {
		self.seen[3], self.seen[2], self.seen[1], self.seen[0] = self.seen[2], self.seen[1], self.seen[0], 0
	}
	if n == 0 {
		return
	}
	for i := 3; 0 < i; i-- {
		self.seen[i] = self.seen[i]<<n | self.seen[i-1]>>(64-n)
	}
	self.seen[0] <<= n
}

// One direction of the data channel: AES-256-GCM with its implicit iv.
type ovpnAead struct {
	aead       cipher.AEAD
	implicitIv [ovpnImplicitIvSize]byte
}

func newOvpnAead(key []byte) (*ovpnAead, error) {
	// one OpenVPN key: the cipher key is the first 32 of its 64 cipher
	// bytes, and the implicit iv the first 8 of its 64 hmac bytes
	block, err := aes.NewCipher(key[0:32])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	a := &ovpnAead{aead: aead}
	copy(a.implicitIv[:], key[64:64+ovpnImplicitIvSize])
	return a, nil
}

func (self *ovpnAead) nonce(packetId uint32) [12]byte {
	var nonce [12]byte
	binary.BigEndian.PutUint32(nonce[0:4], packetId)
	copy(nonce[4:], self.implicitIv[:])
	return nonce
}

// The data channel keys of one key id.
type ovpnDataKey struct {
	keyId   byte
	encrypt *ovpnAead
	decrypt *ovpnAead
	// the last packet id sent; ids start at 1
	sendPacketId atomic.Uint32
	replayLock   sync.Mutex
	replay       ovpnReplayWindow
	created      time.Time
}

// Splits the 256 bytes of key material the TLS exporter gives into the
// server's two directions: it sends with the second key and receives with the
// first (OpenVPN's KEY_DIRECTION_INVERSE on a server).
func newOvpnDataKey(keyId byte, keyMaterial []byte, now time.Time) (*ovpnDataKey, error) {
	if len(keyMaterial) != ovpnKeyMaterialSize {
		return nil, fmt.Errorf("openvpn key material is %d bytes, want %d", len(keyMaterial), ovpnKeyMaterialSize)
	}
	decrypt, err := newOvpnAead(keyMaterial[0:ovpnStaticKeySize])
	if err != nil {
		return nil, err
	}
	encrypt, err := newOvpnAead(keyMaterial[ovpnStaticKeySize:])
	if err != nil {
		return nil, err
	}
	return &ovpnDataKey{keyId: keyId, encrypt: encrypt, decrypt: decrypt, created: now}, nil
}

// Seals one data packet after dst: header, packet id, tag, ciphertext. ok is
// false once the packet ids of the key are used up. plaintext must not overlap
// dst's spare capacity.
func (self *ovpnDataKey) seal(dst []byte, peerId uint32, plaintext []byte) ([]byte, bool) {
	packetId := self.sendPacketId.Add(1)
	if packetId == 0 || ovpnMaxDataPacketId < packetId {
		return dst, false
	}
	// header and packet id, the tag's place, then the ciphertext and the
	// tag as Seal writes them; the tag then moves to its place
	need := ovpnDataOverhead + len(plaintext) + ovpnAeadTagSize
	if cap(dst)-len(dst) < need {
		grown := make([]byte, len(dst), len(dst)+need)
		copy(grown, dst)
		dst = grown
	}
	start := len(dst)
	out := dst[start : start+need]
	binary.BigEndian.PutUint32(out[0:4], ovpnDataV2Header(self.keyId, peerId))
	binary.BigEndian.PutUint32(out[4:8], packetId)
	nonce := self.encrypt.nonce(packetId)
	sealed := self.encrypt.aead.Seal(out[ovpnDataOverhead:ovpnDataOverhead], nonce[:], plaintext, out[0:8])
	copy(out[8:ovpnDataOverhead], sealed[len(plaintext):])
	return dst[:start+ovpnDataOverhead+len(plaintext)], true
}

// Opens one data packet in place and returns its plaintext, which aliases
// packet. As in OpenVPN, a packet with id 0 or without a payload is refused
// even when it authenticates, and takes no place in the replay window.
func (self *ovpnDataKey) open(packet []byte) ([]byte, error) {
	if len(packet) <= ovpnDataOverhead {
		return nil, errOvpnShortPacket
	}
	packetId := binary.BigEndian.Uint32(packet[4:8])
	if packetId == 0 {
		return nil, errOvpnPacketIdZero
	}
	var tag [ovpnAeadTagSize]byte
	copy(tag[:], packet[8:8+ovpnAeadTagSize])
	ciphertextSize := len(packet) - ovpnDataOverhead
	// make ciphertext || tag contiguous behind the additional data
	copy(packet[8:8+ciphertextSize], packet[ovpnDataOverhead:])
	copy(packet[8+ciphertextSize:], tag[:])
	nonce := self.decrypt.nonce(packetId)
	plaintext, err := self.decrypt.aead.Open(packet[8:8], nonce[:], packet[8:8+ciphertextSize+ovpnAeadTagSize], packet[0:8])
	if err != nil {
		return nil, err
	}
	self.replayLock.Lock()
	accepted := self.replay.accept(uint64(packetId))
	self.replayLock.Unlock()
	if !accepted {
		return nil, errOvpnReplay
	}
	return plaintext, nil
}

// The packet ids a key may send before the session must close: the client
// renegotiates long before, hourly by default, so reaching this means it does
// not, and the session ends rather than reuse a nonce.
const ovpnMaxDataPacketId = 0xf0000000

// The data channel keys of a session: the newest, which encrypts, and the
// one before it, which still decrypts what the client sent before it switched.
type ovpnDataKeys struct {
	primary  *ovpnDataKey
	previous *ovpnDataKey
	// when previous stops decrypting
	previousUntil time.Time
}

func (self *ovpnDataKeys) forKeyId(keyId byte) *ovpnDataKey {
	if self == nil {
		return nil
	}
	if self.primary != nil && self.primary.keyId == keyId {
		return self.primary
	}
	if self.previous != nil && self.previous.keyId == keyId {
		return self.previous
	}
	return nil
}

// A control message waiting for its ack.
type ovpnOutMessage struct {
	opcode    byte
	messageId uint32
	payload   []byte
	sent      bool
	nextTry   time.Time
	timeout   time.Duration
	// acks of later messages since the last send; three trigger a resend
	laterAcks int
}

// The reliability layer of one key id (OpenVPN reliable.c).
type ovpnReliable struct {
	nextSendId uint32
	// unacked messages in message id order, sent or not
	out           []*ovpnOutMessage
	nextReceiveId uint32
	received      map[uint32]*ovpnControlMessage
	// ids to ack, oldest first
	pendingAcks []uint32
}

func (self *ovpnReliable) queue(opcode byte, payload []byte) {
	self.out = append(self.out, &ovpnOutMessage{
		opcode:    opcode,
		messageId: self.nextSendId,
		payload:   payload,
	})
	self.nextSendId += 1
}

func (self *ovpnReliable) ack(messageId uint32) {
	for i, m := range self.out {
		if m.messageId == messageId {
			self.out = append(self.out[:i], self.out[i+1:]...)
			for _, earlier := range self.out[:i] {
				if earlier.sent {
					earlier.laterAcks += 1
				}
			}
			return
		}
	}
}

func (self *ovpnReliable) addPendingAck(messageId uint32) {
	for _, id := range self.pendingAcks {
		if id == messageId {
			return
		}
	}
	self.pendingAcks = append(self.pendingAcks, messageId)
}

func (self *ovpnReliable) takeAcks(max int) []uint32 {
	n := min(max, len(self.pendingAcks))
	acks := append([]uint32(nil), self.pendingAcks[:n]...)
	self.pendingAcks = self.pendingAcks[n:]
	return acks
}

// Takes a received message. Returns the messages now in order, oldest first.
func (self *ovpnReliable) receive(m *ovpnControlMessage) []*ovpnControlMessage {
	if self.nextReceiveId+ovpnReceiveWindow <= m.messageId {
		// beyond the window: dropped, and not acked, so the peer resends it
		return nil
	}
	// every other message is acked, a duplicate too, so the peer stops
	// resending it
	self.addPendingAck(m.messageId)
	if m.messageId < self.nextReceiveId {
		return nil
	}
	if self.received == nil {
		self.received = map[uint32]*ovpnControlMessage{}
	}
	self.received[m.messageId] = m
	var ordered []*ovpnControlMessage
	for {
		next, ok := self.received[self.nextReceiveId]
		if !ok {
			return ordered
		}
		delete(self.received, self.nextReceiveId)
		ordered = append(ordered, next)
		self.nextReceiveId += 1
	}
}

// The TLS session of one key id runs over this: Read returns the control
// channel's bytes in order, Write sends them as control messages.
type ovpnControlConn struct {
	keyState *ovpnKeyState
	lock     sync.Mutex
	cond     *sync.Cond
	inbound  []byte
	closed   bool
}

func newOvpnControlConn(keyState *ovpnKeyState) *ovpnControlConn {
	c := &ovpnControlConn{keyState: keyState}
	c.cond = sync.NewCond(&c.lock)
	return c
}

func (self *ovpnControlConn) deliver(payload []byte) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed {
		return
	}
	self.inbound = append(self.inbound, payload...)
	self.cond.Broadcast()
}

func (self *ovpnControlConn) Read(b []byte) (int, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	for len(self.inbound) == 0 && !self.closed {
		self.cond.Wait()
	}
	if len(self.inbound) == 0 {
		return 0, io.EOF
	}
	n := copy(b, self.inbound)
	self.inbound = self.inbound[n:]
	return n, nil
}

func (self *ovpnControlConn) Write(b []byte) (int, error) {
	if err := self.keyState.session.writeControl(self.keyState, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (self *ovpnControlConn) Close() error {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.closed = true
	self.cond.Broadcast()
	return nil
}

func (self *ovpnControlConn) LocalAddr() net.Addr                { return ovpnControlAddr{} }
func (self *ovpnControlConn) RemoteAddr() net.Addr               { return ovpnControlAddr{} }
func (self *ovpnControlConn) SetDeadline(t time.Time) error      { return nil }
func (self *ovpnControlConn) SetReadDeadline(t time.Time) error  { return nil }
func (self *ovpnControlConn) SetWriteDeadline(t time.Time) error { return nil }

type ovpnControlAddr struct{}

func (ovpnControlAddr) Network() string { return "openvpn" }
func (ovpnControlAddr) String() string  { return "openvpn-control" }

// The control state of one key id.
type ovpnKeyState struct {
	session  *ovpnSession
	keyId    byte
	reliable ovpnReliable
	control  *ovpnControlConn
	created  time.Time
	// the key method exchange is done and the key's data keys are in use
	done bool
	// the key's TLS session once done, for the strings the server sends
	// outside the key's own goroutine (RESTART, HALT)
	tls *tls.Conn
}

// Writes a packet to the client.
type ovpnTransport interface {
	send(packet []byte) error
	remote() netip.AddrPort
	isTcp() bool
	close()
}

// What a session's client announced in its key method message.
type ovpnPeerInfo struct {
	values  map[string]string
	ivProto int
}

func parseOvpnPeerInfo(s string) *ovpnPeerInfo {
	info := &ovpnPeerInfo{values: map[string]string{}}
	for _, line := range strings.Split(s, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && key != "" {
			info.values[key] = value
		}
	}
	info.ivProto, _ = strconv.Atoi(info.values["IV_PROTO"])
	return info
}

// The reason a client that differs from the profile we hand out is refused,
// sent as AUTH_FAILED: empty when it may connect.
func (self *ovpnPeerInfo) refusal(options string) string {
	if self.ivProto&ovpnIvProtoTlsKeyExport == 0 {
		return "this client is too old: it needs OpenVPN 2.6 or later (tls-ekm)"
	}
	if self.ivProto&ovpnIvProtoDataV2 == 0 {
		return "this client is too old: it needs OpenVPN 2.6 or later (P_DATA_V2)"
	}
	ciphers := self.values["IV_CIPHERS"]
	if !ovpnListContains(ciphers, OpenVpnDataCipher) {
		return "the data cipher must be " + OpenVpnDataCipher + ": use the profile as it was issued"
	}
	// A client with any compress or comp-lzo setting, a stub included, says
	// ",comp-lzo" in its options (openvpn options.c options_string) and frames
	// its packets for it. The IV_*_STUB and IV_LZ4 flags alone only say what
	// a client could do if the server pushed compression, which it never does:
	// openvpn 2.7 sends the stubs with no compression set.
	if strings.Contains(options, ",comp-lzo") {
		return "compression is not supported: use the profile as it was issued"
	}
	// `dev tap` sends ethernet frames, which the tunnel does not carry
	// (options.c writes ",dev-type tap"); `fragment` frames each packet with a
	// header of its own (",mtu-dynamic"). A client that names no dev type, and
	// the tests' `dev null`, send IP and pass.
	if strings.Contains(options, ",dev-type tap") {
		return "dev tap is not supported: use the profile as it was issued (dev tun)"
	}
	if strings.Contains(options, ",mtu-dynamic") {
		return "fragment is not supported: use the profile as it was issued"
	}
	return ""
}

func ovpnListContains(list string, item string) bool {
	for _, v := range strings.Split(list, ":") {
		if strings.EqualFold(strings.TrimSpace(v), item) {
			return true
		}
	}
	return false
}

// A session of one client.
type ovpnSession struct {
	proxy     *OpenVpnProxy
	transport ovpnTransport
	client    *OpenVpnClient
	// what the client's tls-crypt-v2 metadata named
	profileId       OpenVpnProfileId
	clientSessionId ovpnSessionId
	serverSessionId ovpnSessionId
	tlsCrypt        *ovpnTlsCryptKeys
	peerId          uint32
	created         time.Time
	ctx             context.Context
	cancel          context.CancelFunc

	lock            sync.Mutex
	controlSendId   uint32
	controlSendTime uint32
	controlReplay   ovpnReplayWindow
	keyStates       map[byte]*ovpnKeyState
	latestKeyId     byte
	closed          bool
	// the message of an end that came while the latest key of the
	// established session was in its handshake, held until that key is done
	// or refused (end)
	endMessage string
	// set when the session is ending: it carries no more traffic, and
	// closes at closeAfter, once its last control message had time to be
	// acked
	ending             bool
	endReason          string
	closeAfter         time.Time
	peerInfo           *ovpnPeerInfo
	pushReply          string
	established        bool
	tunnel             *ovpnTunnel
	lastPrimaryKeyTime time.Time

	// A replacement can give a live session's profile its first expiry.
	profileExpiry    atomic.Pointer[time.Time]
	dataKeys         atomic.Pointer[ovpnDataKeys]
	lastReceiveNanos atomic.Int64
	lastSendNanos    atomic.Int64
}

// Unwraps a control packet of this session and checks its replay id.
func (self *ovpnSession) unwrapControl(packet []byte) (ovpnTlsCryptHeader, []byte, error) {
	if op := ovpnOpcode(packet[0]); op == ovpnOpHardResetClientV3 || op == ovpnOpControlWkcV1 {
		wrapped, _, err := splitOvpnWkc(packet)
		if err != nil {
			return ovpnTlsCryptHeader{}, nil, err
		}
		packet = wrapped
	}
	h, cleartext, err := self.tlsCrypt.unwrap(packet)
	if err != nil {
		return h, nil, err
	}
	if h.sessionId != self.clientSessionId {
		return h, nil, errors.New("openvpn control packet of another session")
	}
	if !self.controlReplay.accept(uint64(h.netTime)<<32 | uint64(h.packetId)) {
		return h, nil, errOvpnReplay
	}
	return h, cleartext, nil
}

// Handles one control packet. Holds the session lock.
func (self *ovpnSession) receiveControl(packet []byte, now time.Time) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed {
		return errOvpnSessionClosed
	}
	h, cleartext, err := self.unwrapControl(packet)
	if err != nil {
		return err
	}
	op := ovpnOpcode(h.header)
	keyId := ovpnKeyId(h.header)
	m, err := parseOvpnControlMessage(cleartext, op != ovpnOpAckV1)
	if err != nil {
		return err
	}
	self.lastReceiveNanos.Store(now.UnixNano())

	keyState := self.keyStates[keyId]
	switch op {
	case ovpnOpHardResetClientV3:
		// a resend of the reset that made the session: ack it again
		if keyId != 0 || keyState == nil || m.messageId != 0 {
			return errors.New("openvpn hard reset inside a session")
		}
	case ovpnOpSoftResetV1:
		if keyState == nil {
			if !self.established || keyId != ovpnNextKeyId(self.latestKeyId) || m.messageId != 0 {
				return fmt.Errorf("openvpn soft reset for key id %d out of turn", keyId)
			}
			keyState = self.newKeyState(keyId, now)
			// the server's soft reset goes first, as OpenVPN's does
			keyState.reliable.queue(ovpnOpSoftResetV1, nil)
			self.latestKeyId = keyId
			self.proxy.renegotiations.Add(1)
			self.proxy.workers.Go(func() { self.runKeyStateAlone(keyState) })
		}
	case ovpnOpControlV1, ovpnOpAckV1, ovpnOpControlWkcV1:
		if keyState == nil {
			return fmt.Errorf("openvpn control packet for unknown key id %d", keyId)
		}
	default:
		return fmt.Errorf("openvpn %s refused", ovpnOpcodeName(op))
	}

	if 0 < len(m.acks) {
		if m.ackSessionId != self.serverSessionId {
			return errors.New("openvpn ack names another session")
		}
		for _, ack := range m.acks {
			keyState.reliable.ack(ack)
		}
	}
	if m.hasMessageId {
		for _, ordered := range keyState.reliable.receive(m) {
			if ordered.messageId == 0 {
				// message 0 of a key id is the client's reset, which
				// carries no TLS bytes
				continue
			}
			keyState.control.deliver(ordered.payload)
		}
	}
	self.flushWithLock(now)
	return nil
}

// Key ids after 0 run 1 to 7 and wrap to 1.
func ovpnNextKeyId(keyId byte) byte {
	next := (keyId + 1) & ovpnKeyIdMask
	if next == 0 {
		next = 1
	}
	return next
}

func (self *ovpnSession) newKeyState(keyId byte, now time.Time) *ovpnKeyState {
	keyState := &ovpnKeyState{session: self, keyId: keyId, created: now}
	keyState.control = newOvpnControlConn(keyState)
	self.keyStates[keyId] = keyState
	return keyState
}

// Queues TLS bytes as control messages and sends what the window allows.
func (self *ovpnSession) writeControl(keyState *ovpnKeyState, b []byte) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.keyStates[keyState.keyId] != keyState {
		return errOvpnSessionClosed
	}
	for 0 < len(b) {
		n := min(len(b), ovpnControlMaxPayload)
		keyState.reliable.queue(ovpnOpControlV1, bytes.Clone(b[:n]))
		b = b[n:]
	}
	self.flushWithLock(time.Now())
	return nil
}

// Sends the control messages the windows allow, resends those whose time has
// come, and sends the remaining acks. Holds the session lock.
func (self *ovpnSession) flushWithLock(now time.Time) {
	for _, keyState := range self.keyStates {
		r := &keyState.reliable
		for i, m := range r.out {
			if ovpnSendWindow <= i {
				break
			}
			if m.sent && now.Before(m.nextTry) && m.laterAcks < 3 {
				continue
			}
			if !m.sent {
				m.timeout = self.proxy.settings.ControlRetransmitTimeout
			} else {
				m.timeout = min(2*m.timeout, self.proxy.settings.ControlRetransmitMaxTimeout)
				self.proxy.controlResends.Add(1)
			}
			m.sent = true
			m.nextTry = now.Add(m.timeout)
			m.laterAcks = 0
			cm := &ovpnControlMessage{
				acks:         r.takeAcks(ovpnMaxAcksPiggyback),
				hasMessageId: true,
				messageId:    m.messageId,
				payload:      m.payload,
			}
			cm.ackSessionId = self.clientSessionId
			self.sendControlWithLock(ovpnHeader(m.opcode, keyState.keyId), cm)
		}
		for 0 < len(r.pendingAcks) {
			cm := &ovpnControlMessage{acks: r.takeAcks(ovpnMaxAcksStandalone), ackSessionId: self.clientSessionId}
			self.sendControlWithLock(ovpnHeader(ovpnOpAckV1, keyState.keyId), cm)
		}
	}
}

func (self *ovpnSession) sendControlWithLock(header byte, m *ovpnControlMessage) {
	self.controlSendId += 1
	if self.controlSendId == 0 {
		// the tls-crypt replay ids of a session ran out; it cannot go on
		self.closeWithLock("control packet ids ran out")
		return
	}
	packet := self.tlsCrypt.wrap(ovpnTlsCryptHeader{
		header:    header,
		sessionId: self.serverSessionId,
		packetId:  self.controlSendId,
		netTime:   self.controlSendTime,
	}, appendOvpnControlMessage(nil, m))
	if err := self.transport.send(packet); err == nil {
		self.lastSendNanos.Store(time.Now().UnixNano())
	}
}

// Runs the TLS session of one key id: the handshake, the key method exchange
// and, on key 0, the push; then the control messages that follow.
func (self *ovpnSession) runKeyState(keyState *ovpnKeyState) {
	defer keyState.control.Close()
	err := self.negotiateKey(keyState)
	if err != nil {
		reason := fmt.Sprintf("key %d: %s", keyState.keyId, err)
		// the reason names no client and no address
		if self.proxy.log.V(1).Enabled() {
			self.proxy.log.Infof("[ovpn]session ended: %s\n", reason)
		}
		self.close(reason)
	}
}

// A client refused after its TLS handshake, with the reason it is told in
// AUTH_FAILED and the bounded label it is counted by.
type ovpnRefusal struct {
	reason string
	metric string
}

func (self *ovpnRefusal) Error() string {
	return "refused: " + self.reason
}

func (self *ovpnSession) negotiateKey(keyState *ovpnKeyState) error {
	settings := self.proxy.settings
	ctx, cancel := context.WithTimeout(self.ctx, settings.HandshakeTimeout)
	defer cancel()
	self.proxy.workers.Go(func() {
		<-ctx.Done()
		if !keyState.isDone() {
			keyState.control.Close()
		}
	})

	tlsConn := tls.Server(keyState.control, self.proxy.tlsConfig(self))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		self.proxy.countRefusal("tls")
		return fmt.Errorf("tls handshake: %w", err)
	}
	state := tlsConn.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		self.proxy.countRefusal("tls_version")
		return &ovpnRefusal{reason: "TLS 1.3 is required", metric: "tls_version"}
	}
	self.proxy.countHandshake(state)

	clientMessage, err := readOvpnKeyMethod(tlsConn)
	if err != nil {
		return fmt.Errorf("key method: %w", err)
	}
	// The server's key method goes first, refused or not: a client reads
	// whatever comes next as the server's key method, and only an AUTH_FAILED
	// that follows one reaches it as a reason (OpenVPN sends it the same way).
	if _, err := tlsConn.Write(ovpnServerKeyMethod(settings)); err != nil {
		return fmt.Errorf("key method write: %w", err)
	}
	if settings.Tls13CipherSuite != 0 && state.CipherSuite != settings.Tls13CipherSuite {
		return self.refuse(tlsConn, &ovpnRefusal{
			reason: "the TLS cipher suite must be " + tls.CipherSuiteName(settings.Tls13CipherSuite) + ": use the profile as it was issued",
			metric: "tls_suite",
		})
	}
	peerInfo := parseOvpnPeerInfo(clientMessage.peerInfo)
	if clientMessage.username != "" || clientMessage.password != "" {
		return self.refuse(tlsConn, &ovpnRefusal{reason: "a username and password are not used: use the profile as it was issued", metric: "user_pass"})
	}
	if refusal := peerInfo.refusal(clientMessage.options); refusal != "" {
		return self.refuse(tlsConn, &ovpnRefusal{reason: refusal, metric: "client_options"})
	}
	// the plan, and whatever else the caller checks, on every key
	if settings.AuthorizeClient != nil {
		if err := settings.AuthorizeClient(self.client); err != nil {
			return self.refuse(tlsConn, &ovpnRefusal{reason: err.Error(), metric: "authorize"})
		}
	}

	keyMaterial, err := state.ExportKeyingMaterial(ovpnEkmDataKeysLabel, nil, ovpnKeyMaterialSize)
	if err != nil {
		return fmt.Errorf("export keying material: %w", err)
	}
	dataKey, err := newOvpnDataKey(keyState.keyId, keyMaterial, time.Now())
	clear(keyMaterial)
	if err != nil {
		return err
	}

	if keyState.keyId == 0 {
		pushReply, err := self.establish(peerInfo, dataKey)
		if err != nil {
			return self.refuse(tlsConn, &ovpnRefusal{reason: err.Error(), metric: "establish"})
		}
		// a client that can take it gets the reply without asking
		if peerInfo.ivProto&ovpnIvProtoRequestPush != 0 {
			if _, err := tlsConn.Write(ovpnControlString(pushReply)); err != nil {
				return err
			}
		}
	} else {
		self.installDataKey(dataKey)
	}
	keyState.setDone(tlsConn)

	// the control messages of an established key
	reader := &ovpnControlStringReader{r: tlsConn}
	for {
		message, err := reader.next()
		if err != nil {
			if keyState.keyId == self.currentKeyId() {
				return fmt.Errorf("control channel: %w", err)
			}
			// a key the client renegotiated away
			return nil
		}
		switch {
		case message == "PUSH_REQUEST":
			if pushReply := self.currentPushReply(); pushReply != "" {
				if _, err := tlsConn.Write(ovpnControlString(pushReply)); err != nil {
					return err
				}
			}
		case message == "EXIT" || strings.HasPrefix(message, "EXIT,"):
			self.proxy.clientExits.Add(1)
			self.close("client exit")
			return nil
		}
	}
}

// Tells the client why it is refused and closes the session once the reason
// has had time to reach it. A session that ended during this handshake (a
// renegotiation, end) tells the client the end's message instead, keeps the
// end's reason, and counts no refusal.
func (self *ovpnSession) refuse(tlsConn *tls.Conn, refusal *ovpnRefusal) error {
	var message, reason string
	var held bool
	var tunnel *ovpnTunnel
	func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		message = self.endMessage
		self.endMessage = ""
		held = message != ""
		if !held {
			message = "AUTH_FAILED," + refusal.reason
		}
		if !self.ending {
			self.endReason = refusal.metric
		}
		reason = self.endReason
		tunnel = self.tunnel
		self.tunnel = nil
		self.ending = true
		self.closeAfter = time.Now().Add(self.proxy.settings.EndLinger)
	}()
	if !held {
		self.proxy.countRefusal(refusal.metric)
	}
	if tunnel != nil {
		self.proxy.releaseTunnel(tunnel)
	}
	_, _ = tlsConn.Write(ovpnControlString(message))
	<-self.ctx.Done()
	if held {
		return fmt.Errorf("ended during the handshake: %s", reason)
	}
	return refusal
}

func (self *ovpnKeyState) isDone() bool {
	self.session.lock.Lock()
	defer self.session.lock.Unlock()
	return self.done
}

// Marks the key done. The message of an end held while this key was the
// latest one in its handshake goes to the client now, on this key, and the
// session lingers from here.
func (self *ovpnKeyState) setDone(tlsConn *tls.Conn) {
	session := self.session
	var message string
	func() {
		session.lock.Lock()
		defer session.lock.Unlock()
		self.done = true
		self.tls = tlsConn
		if !session.closed && session.endMessage != "" && self.keyId == session.latestKeyId {
			message = session.endMessage
			session.endMessage = ""
			session.closeAfter = time.Now().Add(session.proxy.settings.EndLinger)
		}
	}()
	if message != "" {
		_, _ = tlsConn.Write(ovpnControlString(message))
	}
}

func (self *ovpnSession) currentKeyId() byte {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.latestKeyId
}

func (self *ovpnSession) currentPushReply() string {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.pushReply
}

// Claims this proxy while the session is locked against shutdown. A profile
// can disappear during the handshake before its end notification arrives.
func (self *ovpnSession) claimProxyWithLock() (*ovpnSession, bool) {
	if self.closed || self.ending {
		return nil, false
	}
	p := self.proxy
	p.stateLock.Lock()
	defer p.stateLock.Unlock()
	current := p.clientWithLock(self.profileId, self.client.Transport, time.Now())
	if current == nil || current.CertificateSha256 != self.client.CertificateSha256 || current.ProxyKey != self.client.ProxyKey {
		return nil, false
	}
	previous := p.proxySessions[current.ProxyKey]
	p.proxySessions[current.ProxyKey] = self
	return previous, true
}

// Opens the session's tunnel with its first data key and returns the push
// reply that tells the client its address and settings. A tunnel the session does
// not take, also after a failure, is released.
func (self *ovpnSession) establish(peerInfo *ovpnPeerInfo, dataKey *ovpnDataKey) (string, error) {
	tunnel, err := self.proxy.openTunnel(self)
	if err != nil {
		return "", err
	}
	taken := false
	defer func() {
		if !taken {
			self.proxy.releaseTunnel(tunnel)
		}
	}()
	pushReply := ovpnPushReply(self.proxy.settings, tunnel, self.peerId, peerInfo)
	var replaced *ovpnSession
	func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		previous, ok := self.claimProxyWithLock()
		if !ok {
			return
		}
		self.peerInfo = peerInfo
		self.pushReply = pushReply
		self.lastPrimaryKeyTime = dataKey.created
		self.dataKeys.Store(&ovpnDataKeys{primary: dataKey})
		self.established = true
		self.tunnel = tunnel
		taken = true
		replaced = previous
	}()
	if !taken {
		return "", errOvpnSessionClosed
	}
	self.proxy.sessionEstablished(self, replaced)
	tunnel.currentTun(time.Now(), nil)
	return pushReply, nil
}

// Makes a renegotiated key the one that encrypts. The key before it decrypts
// for KeyTransitionTimeout more, for what the client sent before it switched;
// every finished key before that goes now, so a key id is free again by the
// time the ids wrap (1 to 7) however often the client renegotiates.
func (self *ovpnSession) installDataKey(dataKey *ovpnDataKey) {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.lastPrimaryKeyTime = dataKey.created
	old := self.dataKeys.Load()
	next := &ovpnDataKeys{primary: dataKey}
	if old != nil && old.primary != nil {
		next.previous = old.primary
		next.previousUntil = time.Now().Add(self.proxy.settings.KeyTransitionTimeout)
	}
	self.dataKeys.Store(next)
	for keyId, keyState := range self.keyStates {
		if keyId == dataKey.keyId || (next.previous != nil && keyId == next.previous.keyId) || !keyState.done {
			continue
		}
		keyState.control.Close()
		delete(self.keyStates, keyId)
	}
}

// Handles one data packet: an IP packet for the tunnel, a ping, or an OCC
// exit. The packet is the caller's buffer and is decrypted in place.
func (self *ovpnSession) receiveData(packet []byte, now time.Time) error {
	keys := self.dataKeys.Load()
	dataKey := keys.forKeyId(ovpnKeyId(packet[0]))
	if dataKey == nil {
		return errors.New("openvpn data packet for a key without data keys")
	}
	plaintext, err := dataKey.open(packet)
	if err != nil {
		return err
	}
	self.proxy.packetsFromClient.Add(1)
	self.lastReceiveNanos.Store(now.UnixNano())
	switch {
	case bytes.Equal(plaintext, ovpnPingMessage):
	case len(plaintext) == len(ovpnOccMagic)+1 && bytes.Equal(plaintext[:len(ovpnOccMagic)], ovpnOccMagic):
		if plaintext[len(ovpnOccMagic)] == ovpnOccExit {
			self.proxy.clientExits.Add(1)
			self.close("client exit")
		}
	case bytes.HasPrefix(plaintext, ovpnOccMagic):
	default:
		self.lock.Lock()
		tunnel := self.tunnel
		self.lock.Unlock()
		if tunnel != nil {
			tunnel.fromClient(plaintext)
		}
	}
	return nil
}

// Encrypts one packet to the client with the newest key.
func (self *ovpnSession) sendData(plaintext []byte, scratch []byte) ([]byte, error) {
	keys := self.dataKeys.Load()
	if keys == nil || keys.primary == nil {
		return scratch, errOvpnSessionClosed
	}
	packet, ok := keys.primary.seal(scratch[:0], self.peerId, plaintext)
	if !ok {
		self.close("data packet ids ran out without a renegotiation")
		return packet, errOvpnSessionClosed
	}
	if err := self.transport.send(packet); err != nil {
		return packet, err
	}
	self.lastSendNanos.Store(time.Now().UnixNano())
	return packet, nil
}

// The session's timers, called every MaintenanceInterval: resends, the
// keepalive ping, the receive timeout, the key lifetime, and the end of a
// renegotiated-away key.
func (self *ovpnSession) tick(now time.Time) {
	settings := self.proxy.settings
	var sendPing bool
	var endMessage, endReason string
	func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		if self.closed {
			return
		}
		if self.ending {
			if now.After(self.closeAfter) {
				self.closeWithLock(self.endReason)
				return
			}
			self.flushWithLock(now)
			return
		}
		if expiry := self.profileExpiry.Load(); expiry != nil && !expiry.IsZero() && !now.Before(*expiry) {
			endMessage, endReason = "AUTH_FAILED,this profile was replaced and has expired", "expired"
			return
		}
		lastReceive := time.Unix(0, self.lastReceiveNanos.Load())
		if settings.ReceiveTimeout < now.Sub(lastReceive) {
			self.closeWithLock("receive timeout")
			return
		}
		for keyId, keyState := range self.keyStates {
			if !keyState.done && settings.HandshakeTimeout < now.Sub(keyState.created) {
				if keyId == 0 {
					self.closeWithLock("handshake timeout")
					return
				}
				// a renegotiation that never finished; the client restarts
				keyState.control.Close()
				delete(self.keyStates, keyId)
			}
		}
		// a key id the client renegotiated away keeps its control state as
		// long as its data key decrypts
		if keys := self.dataKeys.Load(); keys != nil && keys.previous != nil && now.After(keys.previousUntil) {
			retired := keys.previous.keyId
			self.dataKeys.Store(&ovpnDataKeys{primary: keys.primary})
			if keyState := self.keyStates[retired]; keyState != nil && retired != self.latestKeyId {
				keyState.control.Close()
				delete(self.keyStates, retired)
			}
		}
		if self.established && settings.KeyLifetime < now.Sub(self.lastPrimaryKeyTime) {
			// the client stopped renegotiating; a new session gets new keys
			endMessage, endReason = "RESTART", "key lifetime"
			return
		}
		self.flushWithLock(now)
		lastSend := time.Unix(0, self.lastSendNanos.Load())
		sendPing = self.established && settings.PingInterval <= now.Sub(lastSend)
	}()
	if endReason != "" {
		self.end(endMessage, endReason)
		return
	}
	if sendPing {
		scratch := make([]byte, 0, ovpnDataOverhead+len(ovpnPingMessage))
		_, _ = self.sendData(ovpnPingMessage, scratch)
	}
}

// Ends the session. Its tunnel is released at once. A message (RESTART, HALT,
// AUTH_FAILED) goes to the client on the latest key's TLS session, and the
// session lingers for EndLinger so the message is resent until acked. In an
// established session whose latest key is still in its handshake (key 0
// between establish and the end of its key method exchange, where an end from
// the tunnel's first open lands, or a renegotiation) the message is held:
// setDone sends it once the key is done, refuse sends it in place of its own
// reason, and if the handshake fails the session closes as it would have, at
// the latest when the handshake would time out. Without a message or a latest
// key, and before establish, the session closes now: an expiry or a removal
// does not keep a first handshake going. The first end's message and reason
// stand.
func (self *ovpnSession) end(message string, reason string) {
	var tunnel *ovpnTunnel
	var tlsConn *tls.Conn
	func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		if self.closed || self.ending {
			return
		}
		keyState := self.keyStates[self.latestKeyId]
		if message == "" || keyState == nil || !(keyState.done || self.established) {
			self.closeWithLock(reason)
			return
		}
		tunnel = self.tunnel
		self.tunnel = nil
		self.ending = true
		self.endReason = reason
		if keyState.done {
			tlsConn = keyState.tls
			self.closeAfter = time.Now().Add(self.proxy.settings.EndLinger)
		} else {
			self.endMessage = message
			self.closeAfter = keyState.created.Add(self.proxy.settings.HandshakeTimeout)
		}
	}()
	if tunnel != nil {
		self.proxy.releaseTunnel(tunnel)
	}
	if tlsConn != nil {
		_, _ = tlsConn.Write(ovpnControlString(message))
	}
}

func (self *ovpnSession) close(reason string) {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.closeWithLock(reason)
}

func (self *ovpnSession) closeWithLock(reason string) {
	if self.closed {
		return
	}
	self.closed = true
	self.endMessage = ""
	tunnel := self.tunnel
	self.tunnel = nil
	self.cancel()
	self.proxy.workers.Go(func() {
		connect.HandleError(func() { self.proxy.sessionClosed(self, tunnel, reason) })
	})
	// last, since the bridge forgets the session whatever a key's state is
	for _, keyState := range self.keyStates {
		keyState.control.Close()
	}
}

// Ends the session alone after a failure of this program in its own work.
func (self *ovpnSession) fail() {
	self.proxy.failures.Add(1)
	self.close("failure")
}

// Reads client key method 2 messages (OpenVPN ssl.c key_method_2_read).
type ovpnKeyMethodMessage struct {
	options  string
	username string
	password string
	peerInfo string
}

func readOvpnKeyMethod(r io.Reader) (*ovpnKeyMethodMessage, error) {
	buf := make([]byte, 0, 1024)
	chunk := make([]byte, 2048)
	for {
		n, err := r.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if message, complete, parseErr := parseOvpnClientKeyMethod(buf); parseErr != nil {
			return nil, parseErr
		} else if complete {
			return message, nil
		}
		if err != nil {
			return nil, err
		}
		if ovpnMaxKeyMethodSize < len(buf) {
			return nil, errors.New("key method message too large")
		}
	}
}

// Parses a client's key method 2 message: a zero word, the key method, the
// client's key source (pre-master and two randoms, unused with the keying
// material exporter), then the options, username, password and peer info,
// each a 16 bit length and a NUL terminated string. complete is false while
// more bytes are needed.
func parseOvpnClientKeyMethod(b []byte) (message *ovpnKeyMethodMessage, complete bool, err error) {
	const keySourceSize = 48 + 32 + 32
	if len(b) < 4+1+keySourceSize {
		return nil, false, nil
	}
	if binary.BigEndian.Uint32(b[0:4]) != 0 {
		return nil, false, errors.New("key method message does not start with zero")
	}
	if b[4]&0x0f != 2 {
		return nil, false, fmt.Errorf("key method %d refused", b[4]&0x0f)
	}
	b = b[4+1+keySourceSize:]
	var strs [4]string
	// openvpn always writes all four, an empty one as a zero length
	for i := range strs {
		if len(b) < 2 {
			return nil, false, nil
		}
		n := int(binary.BigEndian.Uint16(b[0:2]))
		if len(b) < 2+n {
			return nil, false, nil
		}
		s := b[2 : 2+n]
		if 0 < n && s[n-1] == 0 {
			s = s[:n-1]
		}
		strs[i] = string(s)
		b = b[2+n:]
	}
	return &ovpnKeyMethodMessage{options: strs[0], username: strs[1], password: strs[2], peerInfo: strs[3]}, true, nil
}

// The server's key method 2 message: no pre-master, two randoms, the options
// string, no username or password, and no peer info.
func ovpnServerKeyMethod(settings *OpenVpnProxySettings) []byte {
	b := make([]byte, 0, 256)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = append(b, 2)
	random := make([]byte, 64)
	_, _ = rand.Read(random)
	b = append(b, random...)
	b = appendOvpnString(b, ovpnServerOptionsString(settings))
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	return b
}

func appendOvpnString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)+1))
	b = append(b, s...)
	return append(b, 0)
}

// The options string a client compares with its own (OpenVPN options.c
// options_string). A difference only makes the client log a warning.
func ovpnServerOptionsString(settings *OpenVpnProxySettings) string {
	return fmt.Sprintf(
		"V4,dev-type tun,link-mtu %d,tun-mtu %d,proto UDPv4,auth [null-digest],keysize 256,key-method 2,tls-server",
		settings.TunMtu+ovpnDataOverhead+1,
		settings.TunMtu,
	)
}

// A control channel message: a string and its NUL.
func ovpnControlString(s string) []byte {
	b := make([]byte, 0, len(s)+1)
	b = append(b, s...)
	return append(b, 0)
}

// Splits the control channel's plaintext into its NUL terminated messages.
type ovpnControlStringReader struct {
	r   io.Reader
	buf []byte
}

func (self *ovpnControlStringReader) next() (string, error) {
	chunk := make([]byte, 1024)
	for {
		if i := bytes.IndexByte(self.buf, 0); 0 <= i {
			message := strings.TrimRight(string(self.buf[:i]), "\r\n")
			self.buf = self.buf[i+1:]
			return message, nil
		}
		if ovpnMaxControlString < len(self.buf) {
			return "", errors.New("control message too large")
		}
		n, err := self.r.Read(chunk)
		self.buf = append(self.buf, chunk[:n]...)
		if err != nil && n == 0 {
			return "", err
		}
	}
}

// The options the client takes from the server: its address, routes and dns,
// keepalives, the peer id and the data channel settings.
func ovpnPushReply(settings *OpenVpnProxySettings, tunnel *ovpnTunnel, peerId uint32, peerInfo *ovpnPeerInfo) string {
	// IPv4 only, as the WireGuard profile: an IPv6 address on the tunnel,
	// which block-ipv6 needs, is fatal to a linux client with IPv6 turned
	// off (openvpn 2.6 tun.c), and routers run so
	options := []string{
		"redirect-gateway def1",
		"route-gateway " + tunnel.gateway.String(),
		"topology subnet",
		fmt.Sprintf("ping %d", int(settings.PingInterval/time.Second)),
		fmt.Sprintf("ping-restart %d", int(settings.PingRestart/time.Second)),
	}
	for _, dns := range settings.Dns {
		options = append(options, "dhcp-option DNS "+dns.String())
	}
	if peerInfo.ivProto&ovpnIvProtoDnsOption != 0 && 0 < len(settings.Dns) {
		addrs := make([]string, len(settings.Dns))
		for i, dns := range settings.Dns {
			addrs[i] = dns.String()
		}
		options = append(options, "dns server 0 address "+strings.Join(addrs, " "))
	}
	if peerInfo.values["IV_PLAT"] == "win" {
		options = append(options, "block-outside-dns")
	}
	options = append(options,
		fmt.Sprintf("ifconfig %s %s", tunnel.addr, net.IP(net.CIDRMask(tunnel.prefixBits, 32)).String()),
		fmt.Sprintf("peer-id %d", peerId),
		"cipher "+OpenVpnDataCipher,
	)
	if peerInfo.ivProto&ovpnIvProtoCcExitNotify != 0 {
		options = append(options, "protocol-flags cc-exit tls-ekm")
	} else {
		options = append(options, "key-derivation tls-ekm")
	}
	if _, ok := peerInfo.values["IV_MTU"]; ok && 0 < settings.TunMtu {
		options = append(options, fmt.Sprintf("tun-mtu %d", settings.TunMtu))
	}
	return "PUSH_REPLY," + strings.Join(options, ",")
}

// Whether the certificate's SHA-256 is the one the profile names, in constant
// time.
func ovpnCertificateMatches(raw []byte, sha [32]byte) bool {
	got := sha256.Sum256(raw)
	return subtle.ConstantTimeCompare(got[:], sha[:]) == 1
}
