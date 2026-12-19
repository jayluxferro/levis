package v2

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// DefaultMTU is the default path MTU used when fragmenting packets.
const DefaultMTU = 1200

// FragmentPacket splits a packet's optionalData across MTU-sized
// fragments, returning the raw wire bytes of each fragment. Every
// fragment is a valid Levis packet: seqLen is the total fragment
// count and seqNum is the 0-based fragment index. All fragments
// share the same ndnPayloadHash and msgType.
func FragmentPacket(pkt *LevisPacket, mtu int) ([][]byte, error) {
	if pkt == nil {
		return nil, errors.New("levis: cannot fragment a nil packet")
	}
	chunkSize := mtu - FixedHeaderSize
	if chunkSize < 1 {
		return nil, fmt.Errorf("levis: MTU %d leaves no room for the %d-byte header", mtu, FixedHeaderSize)
	}

	wire, err := pkt.MarshalBinary()
	if err != nil {
		return nil, err
	}
	optional := wire[FixedHeaderSize:]

	total := (len(optional) + chunkSize - 1) / chunkSize
	if total < 1 {
		total = 1
	}

	fragments := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(optional) {
			end = len(optional)
		}

		header := make([]byte, FixedHeaderSize)
		copy(header[0:28], pkt.NdnPayloadHash[:])
		header[28] = byte(pkt.MsgType) & 0x07
		binary.BigEndian.PutUint32(header[29:33], uint32(i))
		binary.BigEndian.PutUint32(header[33:37], uint32(total))
		binary.BigEndian.PutUint16(header[37:39], InternetChecksum16(header[:37]))

		fragment := append(header, optional[start:end]...)
		fragments = append(fragments, fragment)
	}
	return fragments, nil
}

// ReassembleFragments reassembles sorted raw fragment bytes into the
// original packet. It verifies that seqNum values have no gaps and
// that all fragments share the same ndnPayloadHash and msgType.
// Following the canonical implementation, the reassembled packet
// carries seqNum 0 and seqLen equal to the fragment count.
func ReassembleFragments(fragments [][]byte) (*LevisPacket, error) {
	if len(fragments) == 0 {
		return nil, errors.New("levis: no fragments to reassemble")
	}

	decoded := make([]*LevisPacket, 0, len(fragments))
	for i, raw := range fragments {
		pkt, err := ParsePacket(raw)
		if err != nil {
			return nil, fmt.Errorf("levis: invalid fragment %d: %w", i, err)
		}
		decoded = append(decoded, pkt)
	}

	// Sort by seqNum (fragment index).
	sort.Slice(decoded, func(i, j int) bool { return decoded[i].SeqNum < decoded[j].SeqNum })

	base := decoded[0]
	expectedCount := int(base.SeqLen)
	for i, pkt := range decoded {
		if int(pkt.SeqNum) != i {
			return nil, fmt.Errorf("levis: fragment gap at index %d: expected seq=%d, got seq=%d", i, i, pkt.SeqNum)
		}
		if int(pkt.SeqLen) != expectedCount {
			return nil, fmt.Errorf("levis: fragment %d seqLen mismatch: got %d, want %d", i, pkt.SeqLen, expectedCount)
		}
		if pkt.NdnPayloadHash != base.NdnPayloadHash {
			return nil, fmt.Errorf("levis: fragment %d ndnPayloadHash mismatch", i)
		}
		if pkt.MsgType != base.MsgType {
			return nil, fmt.Errorf("levis: fragment %d msgType mismatch: got %d, want %d", i, pkt.MsgType, base.MsgType)
		}
	}
	if expectedCount < 1 || len(decoded) != expectedCount {
		return nil, fmt.Errorf("levis: missing fragments: expected %d, got %d", expectedCount, len(decoded))
	}

	var combined []byte
	for _, pkt := range decoded {
		combined = append(combined, pkt.OptionalData...)
	}

	var payload map[string]any
	if err := json.Unmarshal(combined, &payload); err != nil {
		return nil, fmt.Errorf("levis: reassembled payload is not valid JSON: %w", err)
	}

	reassembled := &LevisPacket{
		NdnPayloadHash: base.NdnPayloadHash,
		MsgType:        base.MsgType,
		SeqNum:         0,
		SeqLen:         uint32(len(decoded)),
		OptionalData:   combined,
	}
	// Finalize the checksum field.
	if _, err := reassembled.MarshalBinary(); err != nil {
		return nil, err
	}
	return reassembled, nil
}
