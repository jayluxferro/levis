# levis

Go implementation of the Levis content-centric P2P protocol for IoT and embedded Linux targets (Raspberry Pi, Jetson, Tegra).

Part of the three-language Levis convergence — sharing a single canonical wire format, flow management, and auth layer across Python, TypeScript, and Go.

**v1**: Legacy LiMP 2-byte-header protocol (Technologies 2022, DOI: `10.3390/technologies10010021`).

**v2**: Converged Levis protocol with 39-byte binary header, Blake2b-224 content addressing, 18-rule FlowState, HMAC-SHA256 `AuthenticatedChannel`, production +33 B ChaCha20-Poly1305 `BinarySecureChannel` (64-bit RFC 6479 sliding-window anti-replay), and native Pion DTLS 1.2 PSK over UDP (`github.com/pion/dtls/v3`).

## Wire Format (v2)

**39-byte fixed binary header**: 28 (Blake2b-224 hash) + 1 (msgType) + 4 (seqNum) + 4 (seqLen) + 2 (checksum) + optional UTF-8 JSON payload. Content names are never sent on the wire.

## Quick Start

```bash
cd levis-go

# Run tests
go test ./v2/... ./v2_test/...          # 74 leaf tests (packet, flow, auth, binary AEAD, fragment, Pion DTLS)

# Run demo
go run ./cmd/levis-demo

# Run stress matrix
go run ./cmd/levis-resilience

# Verify golden binary fixtures
go run ./cmd/levis-verify ../p2p-icn-protocol/fixtures

# Run Binary AEAD + Pion DTLS 1.2 PSK security microbenchmark
go run ./cmd/levis-secbench -mode microbench -iters 2000
```

## v2 API

```go
import "github.com/jayluxferro/levis/v2"
```

### Packet encoding

```go
pkt := v2.BuildRequest("sensor/temperature", 7, "telemetry/latest", v2.NewFlowID())
wire, _ := pkt.MarshalBinary()                   // 39+ byte wire format
decoded, _ := v2.ParsePacket(wire)               // round-trip decode
```

### FlowState

```go
fs := v2.NewFlowState(v2.FlowStateConfig{
    TimeoutSteps:       3,
    MaxRetries:         2,
    CompletedCacheSize: 8,
})

req := v2.BuildRequest("sensor/temperature", 7, "telemetry/latest", "flow-1")
tick := 1
fs.Observe(req, &tick)                                   // → awaiting_response
fs.Observe(v2.BuildResponse("sensor/temperature", 7, "25.0", "flow-1"), &tick) // → awaiting_ack
fs.Observe(v2.BuildAck("sensor/temperature", 7, "flow-1"), &tick)              // → completed
fmt.Println(fs.Status())   // "completed"
```

### AuthenticatedChannel & BinarySecureChannel (AEAD)

```go
// Reference HMAC-SHA256 JSON envelope
ac := v2.NewAuthenticatedChannel([]byte("shared-key"), "lan-a", 32)
envelope, _ := ac.Encode(pkt, "nonce-1")
decoded, _ := ac.Decode(envelope)              // verifies MAC, checks replay

// Production +33 B ChaCha20-Poly1305 AEAD envelope with 64-bit sliding replay window
bsc, _ := v2.NewBinarySecureChannel([]byte("shared-key"), "lan-a")
aeadWire, _ := bsc.Seal(pkt, 1)                // exact +33 B overhead
plainPkt, _ := bsc.Open(aeadWire)              // verifies AEAD tag + replay window
```

### TCP transport

```go
import "github.com/jayluxferro/levis/v2/transport"

// Server
srv := &transport.TcpServer{}
srv.OnPacket(func(pkt *v2.LevisPacket) *v2.LevisPacket {
    data := parseData(pkt)
    return v2.BuildResponse("sensor/temperature", pkt.SeqNum, "echo:"+data, flowID(pkt))
})
srv.Listen(5681)
defer srv.Close()

// Client
cli := &transport.TcpTransport{}
cli.Connect("127.0.0.1", 5681)
resp, _ := cli.Send(v2.BuildRequest("sensor/temperature", 1, "ping", "flow-x"))
cli.Close()
```

## Layout

```
levis-go/
├── v1/                    # Legacy LiMP v1 (2-byte header, preserved)
│   └── message.go
├── v2/                    # Converged Levis protocol
│   ├── packet.go          # LevisPacket, MarshalBinary, ParsePacket
│   ├── hash.go            # Blake2b224, InternetChecksum16, ContentHash
│   ├── fragment.go        # FragmentPacket, ReassembleFragments
│   ├── flow.go            # FlowState (18-rule state machine)
│   ├── auth.go            # AuthenticatedChannel (HMAC-SHA256 reference)
│   ├── secure_channel.go  # BinarySecureChannel (+33 B ChaCha20-Poly1305 AEAD + 64-bit replay window)
│   ├── builder.go         # BuildDiscovery, BuildRequest, BuildResponse, BuildAck
│   └── transport/
│       ├── udp.go         # UDP multicast transport
│       ├── tcp.go         # TCP length-prefixed transport
│       └── dtls.go        # Native Pion DTLS 1.2 PSK UDP transport (AES-128-GCM & CCM_8)
├── v2_test/               # Table-driven tests (74 leaf tests)
│   ├── packet_test.go     # Wire format round-trips
│   ├── flow_test.go       # All 18 FlowState rules
│   ├── auth_test.go       # Auth encode/decode, MAC, replay
│   ├── secure_channel_test.go # BinarySecureChannel AEAD & replay tests
│   ├── dtls_test.go       # Native Pion DTLS 1.2 PSK tests
│   └── fragment_test.go   # Fragment/reassembly
├── cmd/
│   ├── levis-demo/        # Minimal request/response/ack exchange
│   ├── levis-resilience/  # Stress matrix JSON output (parity with Python/TS)
│   ├── levis-verify/      # Golden .bin fixture verifier (all 8 fixtures)
│   └── levis-secbench/    # Binary AEAD & native Pion DTLS 1.2 PSK benchmark CLI
├── go.mod
├── go.sum
└── README.md
```

## Cross-Language Interop

All three implementations (Go `levis/v2`, Python `p2p-icn-protocol`, TypeScript `levis-ts-client`) share:

- Identical 39-byte binary header
- Same Blake2b-224 content hashing
- Same FlowState semantics (18 rules)
- Same `AuthenticatedChannel` and +33 B `BinarySecureChannel` AEAD wire formats (8 golden `.bin` fixtures verified bit-for-bit, including on physical NVIDIA Jetson Nano B01 ARM Cortex-A57 hardware)
- **Structurally identical stress matrix JSON output** (8 scenarios verified byte-for-byte against Python and TypeScript)

A packet encoded in Go is byte-for-byte decodable in Python and TypeScript.

## Reference

The original LiMP protocol was published as:

> Agyemang, J.O.; Kponyo, J.J.; Gadze, J.D.; Nunoo-Mensah, H.; Yu, D. *A Lightweight Messaging Protocol for Internet of Things Devices.* Technologies 2022, 10(1), 21. DOI: `10.3390/technologies10010021`
