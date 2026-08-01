// Package v2 implements the converged Levis protocol: 39-byte fixed
// header (28-byte Blake2b-224 content hash + 1-byte message type +
// 4-byte seqNum + 4-byte seqLen + 2-byte RFC 1071 internet checksum)
// followed by variable-length optionalData carrying a UTF-8 JSON
// payload. See SPEC-levis-unification.md §1.
package v2

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// FixedHeaderSize is the total size of the Levis fixed header:
// 28 (hash) + 1 (msgType) + 4 (seqNum) + 4 (seqLen) + 2 (checksum).
const FixedHeaderSize = 39

// LevisType is the packet message type. Only the lower 3 bits of the
// wire byte are used (0-7).
type LevisType uint8

const (
	// DiscoveryRequest asks "is anyone serving this content?"
	DiscoveryRequest LevisType = 0
	// DiscoveryResponse announces "I serve this content".
	DiscoveryResponse LevisType = 1
	// Request is an interest packet — "give me this data".
	Request LevisType = 2
	// Response is a data packet — "here's the data".
	Response LevisType = 3
	// Acknowledgment is the terminal ACK for a completed flow.
	Acknowledgment LevisType = 4
)

// String returns the canonical name of a message type.
func (t LevisType) String() string {
	switch t {
	case DiscoveryRequest:
		return "DiscoveryRequest"
	case DiscoveryResponse:
		return "DiscoveryResponse"
	case Request:
		return "Request"
	case Response:
		return "Response"
	case Acknowledgment:
		return "Acknowledgment"
	default:
		return fmt.Sprintf("LevisType(%d)", t)
	}
}

// LevisPacket is a single Levis protocol packet.
//
// NdnPayloadHash is the 28-byte Blake2b-224 digest of the
// human-readable content name. The readable name itself never
// appears on the wire. OptionalData carries the UTF-8 JSON payload
// (e.g. flow_id, interest, data).
type LevisPacket struct {
	NdnPayloadHash [28]byte
	MsgType        LevisType
	SeqNum         uint32
	SeqLen         uint32
	Checksum       uint16
	OptionalData   []byte
}

// headerChecksum computes the RFC 1071 internet checksum over the
// 37-byte header prefix (everything except the checksum field itself
// and optionalData), as defined by the wire format.
func headerChecksum(pkt *LevisPacket) uint16 {
	var prefix [37]byte
	copy(prefix[0:28], pkt.NdnPayloadHash[:])
	prefix[28] = byte(pkt.MsgType) & 0x07
	binary.BigEndian.PutUint32(prefix[29:33], pkt.SeqNum)
	binary.BigEndian.PutUint32(prefix[33:37], pkt.SeqLen)
	return InternetChecksum16(prefix[:])
}

// MarshalBinary encodes the packet into the canonical 39-byte Levis
// wire format plus optionalData. The checksum field is computed over
// the first 37 header bytes and stored back into p.Checksum.
func (p *LevisPacket) MarshalBinary() ([]byte, error) {
	if p == nil {
		return nil, errors.New("levis: cannot marshal a nil packet")
	}
	if p.MsgType > 0x07 {
		return nil, fmt.Errorf("levis: message type %d exceeds the 3-bit wire field", p.MsgType)
	}

	header := make([]byte, FixedHeaderSize)
	copy(header[0:28], p.NdnPayloadHash[:])
	header[28] = byte(p.MsgType) & 0x07
	binary.BigEndian.PutUint32(header[29:33], p.SeqNum)
	binary.BigEndian.PutUint32(header[33:37], p.SeqLen)
	p.Checksum = InternetChecksum16(header[:37])
	binary.BigEndian.PutUint16(header[37:39], p.Checksum)

	wire := make([]byte, 0, FixedHeaderSize+len(p.OptionalData))
	wire = append(wire, header...)
	wire = append(wire, p.OptionalData...)
	return wire, nil
}

// ParsePacket decodes a Levis packet from raw wire bytes. It rejects
// short packets, checksum mismatches, and unsupported message types.
func ParsePacket(data []byte) (*LevisPacket, error) {
	if len(data) < FixedHeaderSize {
		return nil, fmt.Errorf("levis: packet shorter than the %d-byte fixed header", FixedHeaderSize)
	}

	pkt := &LevisPacket{}
	copy(pkt.NdnPayloadHash[:], data[0:28])
	pkt.MsgType = LevisType(data[28] & 0x07)
	pkt.SeqNum = binary.BigEndian.Uint32(data[29:33])
	pkt.SeqLen = binary.BigEndian.Uint32(data[33:37])
	pkt.Checksum = binary.BigEndian.Uint16(data[37:39])

	computed := InternetChecksum16(data[:37])
	if computed != pkt.Checksum {
		return nil, fmt.Errorf("levis: checksum mismatch: got 0x%04x, want 0x%04x", computed, pkt.Checksum)
	}
	if pkt.MsgType > Acknowledgment {
		return nil, fmt.Errorf("levis: unsupported message type %d", pkt.MsgType)
	}

	pkt.OptionalData = append([]byte(nil), data[FixedHeaderSize:]...)
	return pkt, nil
}
