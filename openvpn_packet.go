package proxy

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// The OpenVPN wire format the bridge speaks (openvpn.go). It follows OpenVPN
// 2.6 (src/openvpn/ssl_pkt.c, tls_crypt.c, reliable.c, crypto.c, ssl.c) and the
// OpenVPN wire protocol draft; no OpenVPN code is used.

// Opcodes, in the high five bits of a packet's first byte. The low three bits
// are the key id.
const (
	ovpnOpSoftResetV1            = 3
	ovpnOpControlV1              = 4
	ovpnOpAckV1                  = 5
	ovpnOpDataV1                 = 6
	ovpnOpHardResetClientV2      = 7
	ovpnOpHardResetServerV2      = 8
	ovpnOpDataV2                 = 9
	ovpnOpHardResetClientV3      = 10
	ovpnOpControlWkcV1           = 11
	ovpnOpcodeShift              = 3
	ovpnKeyIdMask           byte = 0x07
)

func ovpnOpcode(b byte) byte {
	return b >> ovpnOpcodeShift
}

func ovpnKeyId(b byte) byte {
	return b & ovpnKeyIdMask
}

func ovpnHeader(op byte, keyId byte) byte {
	return op<<ovpnOpcodeShift | keyId&ovpnKeyIdMask
}

func ovpnOpcodeName(op byte) string {
	switch op {
	case ovpnOpSoftResetV1:
		return "P_CONTROL_SOFT_RESET_V1"
	case ovpnOpControlV1:
		return "P_CONTROL_V1"
	case ovpnOpAckV1:
		return "P_ACK_V1"
	case ovpnOpDataV1:
		return "P_DATA_V1"
	case ovpnOpHardResetClientV2:
		return "P_CONTROL_HARD_RESET_CLIENT_V2"
	case ovpnOpHardResetServerV2:
		return "P_CONTROL_HARD_RESET_SERVER_V2"
	case ovpnOpDataV2:
		return "P_DATA_V2"
	case ovpnOpHardResetClientV3:
		return "P_CONTROL_HARD_RESET_CLIENT_V3"
	case ovpnOpControlWkcV1:
		return "P_CONTROL_WKC_V1"
	default:
		return fmt.Sprintf("opcode %d", op)
	}
}

// A session id: eight random bytes each end picks for its side of a session.
type ovpnSessionId [8]byte

func newOvpnSessionId() (ovpnSessionId, error) {
	var sid ovpnSessionId
	_, err := rand.Read(sid[:])
	return sid, err
}

const (
	ovpnPacketIdSize  = 4
	ovpnSessionIdSize = 8
	// OpenVPN parses at most 8 acks in a packet and piggybacks at most 4 on a
	// packet that carries a message
	ovpnMaxAcksParsed     = 8
	ovpnMaxAcksPiggyback  = 4
	ovpnMaxAcksStandalone = 8
)

var (
	errOvpnShortPacket = errors.New("openvpn packet too short")
	errOvpnTooManyAcks = errors.New("openvpn packet has too many acks")
	// OpenVPN numbers a key's packets from 1 and refuses id 0
	errOvpnPacketIdZero = errors.New("openvpn packet id is 0")
)

// The cleartext of a control packet, which tls-crypt carries encrypted: the
// acks of the peer's messages and the session id they name, and for every
// opcode but P_ACK_V1 the message id and its payload.
type ovpnControlMessage struct {
	acks         []uint32
	ackSessionId ovpnSessionId
	hasMessageId bool
	messageId    uint32
	payload      []byte
}

// Parses a control packet's cleartext. The payload aliases b.
func parseOvpnControlMessage(b []byte, hasMessageId bool) (*ovpnControlMessage, error) {
	if len(b) < 1 {
		return nil, errOvpnShortPacket
	}
	m := &ovpnControlMessage{}
	ackCount := int(b[0])
	b = b[1:]
	if ovpnMaxAcksParsed < ackCount {
		return nil, errOvpnTooManyAcks
	}
	if len(b) < ackCount*ovpnPacketIdSize {
		return nil, errOvpnShortPacket
	}
	if 0 < ackCount {
		m.acks = make([]uint32, ackCount)
		for i := range ackCount {
			m.acks[i] = binary.BigEndian.Uint32(b[i*ovpnPacketIdSize:])
		}
		b = b[ackCount*ovpnPacketIdSize:]
		if len(b) < ovpnSessionIdSize {
			return nil, errOvpnShortPacket
		}
		copy(m.ackSessionId[:], b[:ovpnSessionIdSize])
		b = b[ovpnSessionIdSize:]
	}
	if hasMessageId {
		if len(b) < ovpnPacketIdSize {
			return nil, errOvpnShortPacket
		}
		m.hasMessageId = true
		m.messageId = binary.BigEndian.Uint32(b)
		m.payload = b[ovpnPacketIdSize:]
	} else if 0 < len(b) {
		return nil, errors.New("openvpn ack packet has a payload")
	}
	return m, nil
}

// Appends a control packet's cleartext to dst.
func appendOvpnControlMessage(dst []byte, m *ovpnControlMessage) []byte {
	dst = append(dst, byte(len(m.acks)))
	for _, ack := range m.acks {
		dst = binary.BigEndian.AppendUint32(dst, ack)
	}
	if 0 < len(m.acks) {
		dst = append(dst, m.ackSessionId[:]...)
	}
	if m.hasMessageId {
		dst = binary.BigEndian.AppendUint32(dst, m.messageId)
		dst = append(dst, m.payload...)
	}
	return dst
}

// Data channel packets: P_DATA_V2 is a header of the opcode, key id and the
// 24 bit peer id, then for AEAD the 32 bit packet id, the 16 byte tag and the
// ciphertext. The header and packet id are the additional data; the nonce is
// the packet id followed by the 8 byte implicit iv of the key.
const (
	ovpnDataV2HeaderSize = 4
	ovpnAeadTagSize      = 16
	ovpnDataOverhead     = ovpnDataV2HeaderSize + ovpnPacketIdSize + ovpnAeadTagSize
	// OpenVPN reserves 0xffffff for no peer id
	ovpnMaxPeerId = 0xfffffe
)

func ovpnDataV2Header(keyId byte, peerId uint32) uint32 {
	return uint32(ovpnHeader(ovpnOpDataV2, keyId))<<24 | peerId&0xffffff
}

// The peer id of a P_DATA_V2 packet.
func ovpnDataV2PeerId(b []byte) (uint32, bool) {
	if len(b) < ovpnDataOverhead || ovpnOpcode(b[0]) != ovpnOpDataV2 {
		return 0, false
	}
	return binary.BigEndian.Uint32(b[0:4]) & 0xffffff, true
}

// Messages in the data channel that are not IP packets: the keepalive ping,
// and OCC messages (OpenVPN occ.c), of which the bridge reads a client's exit
// and ignores the rest.
var (
	ovpnPingMessage = []byte{
		0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
		0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
	}
	ovpnOccMagic = []byte{
		0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81,
		0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c,
	}
)

const ovpnOccExit = 6
