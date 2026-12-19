// Command levis-verify decodes canonical Levis golden binary fixtures
// and prints a deterministic JSON summary for cross-language
// interoperability verification against Python and TypeScript.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	v2 "github.com/jayluxferro/levis/v2"
)

type decodedRecord struct {
	File      string         `json:"file"`
	HashHex   string         `json:"hash_hex"`
	MsgType   uint8          `json:"msg_type"`
	SeqNum    uint32         `json:"seq_num"`
	SeqLen    uint32         `json:"seq_len"`
	Checksum  uint16         `json:"checksum"`
	WireBytes int            `json:"wire_bytes"`
	Payload   map[string]any `json:"payload"`
}

func toRecord(name string, wireLen int, pkt *v2.LevisPacket) (decodedRecord, error) {
	var payload map[string]any
	if len(pkt.OptionalData) > 0 {
		if err := json.Unmarshal(pkt.OptionalData, &payload); err != nil {
			return decodedRecord{}, fmt.Errorf("%s: payload JSON: %w", name, err)
		}
	}
	return decodedRecord{
		File:      name,
		HashHex:   hex.EncodeToString(pkt.NdnPayloadHash[:]),
		MsgType:   uint8(pkt.MsgType),
		SeqNum:    pkt.SeqNum,
		SeqLen:    pkt.SeqLen,
		Checksum:  pkt.Checksum,
		WireBytes: wireLen,
		Payload:   payload,
	}, nil
}

func main() {
	secret := flag.String("secret", "levis-golden-fixture-key", "Shared secret for envelope-auth.bin")
	channelID := flag.String("channel-id", "lan-a", "Channel ID for envelope-auth.bin")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: levis-verify [--secret KEY] [--channel-id ID] <fixtures-dir>")
		os.Exit(2)
	}
	dir := flag.Arg(0)

	singles := []string{
		"packet-discovery.bin",
		"packet-request.bin",
		"packet-response.bin",
		"packet-ack.bin",
	}

	out := make([]decodedRecord, 0, 6)
	for _, name := range singles {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", name, err)
			os.Exit(1)
		}
		pkt, err := v2.ParsePacket(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode %s: %v\n", name, err)
			os.Exit(1)
		}
		rec, err := toRecord(name, len(raw), pkt)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		out = append(out, rec)
	}

	// Fragment reassembly
	frag0, err := os.ReadFile(filepath.Join(dir, "packet-fragmented-0.bin"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read packet-fragmented-0.bin: %v\n", err)
		os.Exit(1)
	}
	frag1, err := os.ReadFile(filepath.Join(dir, "packet-fragmented-1.bin"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read packet-fragmented-1.bin: %v\n", err)
		os.Exit(1)
	}
	reassembled, err := v2.ReassembleFragments([][]byte{frag1, frag0})
	if err != nil {
		fmt.Fprintf(os.Stderr, "reassemble fragments: %v\n", err)
		os.Exit(1)
	}
	rec, err := toRecord("packet-fragmented-reassembled", len(frag0)+len(frag1), reassembled)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out = append(out, rec)

	// Authenticated envelope
	envRaw, err := os.ReadFile(filepath.Join(dir, "envelope-auth.bin"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read envelope-auth.bin: %v\n", err)
		os.Exit(1)
	}
	ch := v2.NewAuthenticatedChannel([]byte(*secret), *channelID, 32)
	envPkt, err := ch.Decode(envRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "decode envelope-auth.bin: %v\n", err)
		os.Exit(1)
	}
	envRec, err := toRecord("envelope-auth.bin", len(envRaw), envPkt)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out = append(out, envRec)

	// Binary AEAD envelope
	aeadRaw, err := os.ReadFile(filepath.Join(dir, "envelope-aead.bin"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read envelope-aead.bin: %v\n", err)
		os.Exit(1)
	}
	aeadCh, err := v2.NewBinarySecureChannel([]byte(*secret), *channelID, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init BinarySecureChannel: %v\n", err)
		os.Exit(1)
	}
	aeadPkt, err := aeadCh.Decode(aeadRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "decode envelope-aead.bin: %v\n", err)
		os.Exit(1)
	}
	aeadRec, err := toRecord("envelope-aead.bin", len(aeadRaw), aeadPkt)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out = append(out, aeadRec)

	enc, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal output: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(enc))
}
