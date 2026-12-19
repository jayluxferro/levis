// Command levis-secbench benchmarks BinarySecureChannel (ChaCha20-Poly1305 AEAD,
// +33 B overhead) and native Pion DTLS 1.2 PSK UDP transport across isolated VMs.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pion/dtls/v3"
	v2 "github.com/jayluxferro/levis/v2"
	"github.com/jayluxferro/levis/v2/transport"
)

const (
	benchSecret  = "levis-secbench-shared-secret-32b"
	benchChannel = "lan-a"
)

func readFrame(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > 10*1024*1024 {
		return nil, fmt.Errorf("invalid frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeFrame(w io.Writer, data []byte) error {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func readProcRSSMB() (rssMB, hwmMB float64) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseFloat(fields[1], 64); err == nil {
					rssMB = kb / 1024.0
				}
			}
		} else if strings.HasPrefix(line, "VmHWM:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseFloat(fields[1], 64); err == nil {
					hwmMB = kb / 1024.0
				}
			}
		}
	}
	return rssMB, hwmMB
}

type statsRow struct {
	PayloadBytes int     `json:"payload_bytes"`
	WireBytes    int     `json:"wire_bytes"`
	Iterations   int     `json:"iterations"`
	MeanMS       float64 `json:"mean_ms"`
	P50MS        float64 `json:"p50_ms"`
	P95MS        float64 `json:"p95_ms"`
	P99MS        float64 `json:"p99_ms"`
}

func summarizeMS(payloadBytes, wireBytes int, durs []float64) statsRow {
	sorted := append([]float64(nil), durs...)
	sort.Float64s(sorted)
	var sum float64
	for _, v := range sorted {
		sum += v
	}
	n := len(sorted)
	p := func(q float64) float64 {
		idx := int(q * float64(n-1))
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return sorted[idx]
	}
	return statsRow{
		PayloadBytes: payloadBytes,
		WireBytes:    wireBytes,
		Iterations:   n,
		MeanMS:       sum / float64(n),
		P50MS:        p(0.50),
		P95MS:        p(0.95),
		P99MS:        p(0.99),
	}
}

func runAEADServer(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", addr, err)
		os.Exit(1)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			rx, _ := v2.NewBinarySecureChannel([]byte(benchSecret), benchChannel, nil)
			tx, _ := v2.NewBinarySecureChannel([]byte(benchSecret), benchChannel, nil)
			for {
				frame, err := readFrame(c)
				if err != nil {
					return
				}
				pkt, err := rx.Decode(frame)
				if err != nil {
					return
				}
				out, err := tx.Encode(pkt)
				if err != nil {
					return
				}
				if err := writeFrame(c, out); err != nil {
					return
				}
			}
		}(conn)
	}
}

func runDTLSServer(addr string, suite string) {
	suites := []dtls.CipherSuiteID{dtls.TLS_PSK_WITH_AES_128_GCM_SHA256}
	if suite == "ccm8" {
		suites = []dtls.CipherSuiteID{dtls.TLS_PSK_WITH_AES_128_CCM_8}
	}
	cfg := transport.DTLSConfig{
		PSK:              []byte(benchSecret),
		PSKIdentityHint:  "levis-dtls-srv",
		CipherSuites:     suites,
		HandshakeTimeout: 5 * time.Second,
	}
	ln, err := transport.ListenDTLS(addr, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dtls listen %s: %v\n", addr, err)
		os.Exit(1)
	}
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			continue
		}
		go func(c *transport.DTLSConn) {
			defer c.Close()
			for {
				pkt, _, err := c.RecvPacket()
				if err != nil {
					return
				}
				if _, err := c.SendPacket(pkt); err != nil {
					return
				}
			}
		}(conn)
	}
}

func runMicrobench(iters int) {
	pkt := v2.BuildRequest("ndn/local/sensor/temperature", 7, strings.Repeat("x", 64), "flow-7")
	plainWire, _ := pkt.MarshalBinary()
	aeadTx, _ := v2.NewBinarySecureChannel([]byte(benchSecret), benchChannel, []byte{1, 2, 3, 4})
	aeadRx, _ := v2.NewBinarySecureChannel([]byte(benchSecret), benchChannel, nil)
	hmacCh := v2.NewAuthenticatedChannel([]byte(benchSecret), benchChannel, 32)

	t0 := time.Now()
	var aeadWire []byte
	for i := 0; i < iters; i++ {
		aeadWire, _ = aeadTx.Encode(pkt)
		_, _ = aeadRx.Decode(aeadWire)
	}
	aeadNS := float64(time.Since(t0).Nanoseconds()) / float64(iters)

	t1 := time.Now()
	var hmacWire []byte
	for i := 0; i < iters; i++ {
		hmacWire, _ = hmacCh.Encode(pkt, fmt.Sprintf("n%d", i))
		_, _ = hmacCh.Decode(hmacWire)
	}
	hmacNS := float64(time.Since(t1).Nanoseconds()) / float64(iters)

	rss, hwm := readProcRSSMB()
	out := map[string]any{
		"iterations":               iters,
		"plain_wire_bytes":         len(plainWire),
		"aead_wire_bytes":          len(aeadWire),
		"aead_overhead_bytes":      len(aeadWire) - len(plainWire),
		"hmac_json_wire_bytes":     len(hmacWire),
		"hmac_json_overhead_bytes": len(hmacWire) - len(plainWire),
		"aead_roundtrip_ns":        aeadNS,
		"hmac_json_roundtrip_ns":   hmacNS,
		"speedup_aead_vs_hmac":     hmacNS / aeadNS,
		"overhead_reduction_pct":   (1.0 - float64(len(aeadWire)-len(plainWire))/float64(len(hmacWire)-len(plainWire))) * 100.0,
		"rss_mb":                   rss,
		"peak_mb":                  hwm,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

func runAEADClient(addr string, iters int) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial %s: %v\n", addr, err)
		os.Exit(1)
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tx, _ := v2.NewBinarySecureChannel([]byte(benchSecret), benchChannel, nil)
	rx, _ := v2.NewBinarySecureChannel([]byte(benchSecret), benchChannel, nil)

	sizes := []int{64, 256, 512, 1024}
	rows := make([]statsRow, 0, len(sizes))
	for _, sz := range sizes {
		pkt := v2.BuildRequest("ndn/local/sensor/temperature", 7, strings.Repeat("x", sz), "flow-aead")
		durs := make([]float64, 0, iters)
		wireLen := 0
		for i := 0; i < iters; i++ {
			t0 := time.Now()
			w, err := tx.Encode(pkt)
			if err != nil {
				fmt.Fprintf(os.Stderr, "encode: %v\n", err)
				os.Exit(1)
			}
			wireLen = len(w)
			if err := writeFrame(conn, w); err != nil {
				fmt.Fprintf(os.Stderr, "write: %v\n", err)
				os.Exit(1)
			}
			respFrame, err := readFrame(conn)
			if err != nil {
				fmt.Fprintf(os.Stderr, "read: %v\n", err)
				os.Exit(1)
			}
			if _, err := rx.Decode(respFrame); err != nil {
				fmt.Fprintf(os.Stderr, "decode: %v\n", err)
				os.Exit(1)
			}
			durs = append(durs, float64(time.Since(t0).Microseconds())/1000.0)
		}
		rows = append(rows, summarizeMS(sz, wireLen, durs))
	}
	rss, hwm := readProcRSSMB()
	out := map[string]any{
		"mode":    "go_binary_aead_tcp",
		"rss_mb":  rss,
		"peak_mb": hwm,
		"results": rows,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

func runDTLSClient(addr string, suite string, hsIters int, rttIters int) {
	suites := []dtls.CipherSuiteID{dtls.TLS_PSK_WITH_AES_128_GCM_SHA256}
	suiteName := "TLS_PSK_WITH_AES_128_GCM_SHA256"
	if suite == "ccm8" {
		suites = []dtls.CipherSuiteID{dtls.TLS_PSK_WITH_AES_128_CCM_8}
		suiteName = "TLS_PSK_WITH_AES_128_CCM_8"
	}
	cfg := transport.DTLSConfig{
		PSK:              []byte(benchSecret),
		PSKIdentityHint:  "levis-dtls-cli",
		CipherSuites:     suites,
		HandshakeTimeout: 5 * time.Second,
	}

	// 1. Measure real cryptographic DTLS PSK handshakes
	hsDurs := make([]float64, 0, hsIters)
	for i := 0; i < hsIters; i++ {
		t0 := time.Now()
		c, err := transport.DialDTLS(context.Background(), addr, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dtls dial %d: %v\n", i, err)
			os.Exit(1)
		}
		hsDurs = append(hsDurs, float64(time.Since(t0).Microseconds())/1000.0)
		_ = c.Close()
	}
	hsStats := summarizeMS(0, 0, hsDurs)

	// 2. Measure encrypted Levis UDP RTT over one established DTLS session
	c, err := transport.DialDTLS(context.Background(), addr, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dtls dial rtt: %v\n", err)
		os.Exit(1)
	}
	defer c.Close()

	sizes := []int{64, 256, 512, 1024}
	rows := make([]statsRow, 0, len(sizes))
	for _, sz := range sizes {
		pkt := v2.BuildRequest("ndn/local/sensor/temperature", 7, strings.Repeat("x", sz), "flow-dtls")
		plain, _ := pkt.MarshalBinary()
		durs := make([]float64, 0, rttIters)
		for i := 0; i < rttIters; i++ {
			t0 := time.Now()
			if _, err := c.SendPacket(pkt); err != nil {
				fmt.Fprintf(os.Stderr, "dtls send: %v\n", err)
				os.Exit(1)
			}
			if _, _, err := c.RecvPacket(); err != nil {
				fmt.Fprintf(os.Stderr, "dtls recv: %v\n", err)
				os.Exit(1)
			}
			durs = append(durs, float64(time.Since(t0).Microseconds())/1000.0)
		}
		// DTLS 1.2 record header (13 B) + explicit nonce (8 B) + AEAD tag (16 B GCM / 8 B CCM_8)
		dtlsOverhead := 13 + 8 + 16
		if suite == "ccm8" {
			dtlsOverhead = 13 + 8 + 8
		}
		rows = append(rows, summarizeMS(sz, len(plain)+dtlsOverhead, durs))
	}

	rss, hwm := readProcRSSMB()
	out := map[string]any{
		"mode":            "native_pion_dtls_1_2_psk",
		"cipher_suite":    suiteName,
		"handshake_ms":    hsStats,
		"rss_mb":          rss,
		"peak_mb":         hwm,
		"rtt_results":     rows,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

func main() {
	mode := flag.String("mode", "microbench", "microbench | aead-server | aead-client | dtls-server | dtls-client")
	addr := flag.String("addr", "0.0.0.0:5686", "listen or dial address")
	suite := flag.String("suite", "gcm", "gcm | ccm8")
	iters := flag.Int("iters", 200, "RTT iterations per size (or microbench iters)")
	hsIters := flag.Int("hs-iters", 50, "DTLS handshake iterations")
	flag.Parse()

	switch *mode {
	case "microbench":
		runMicrobench(*iters)
	case "aead-server":
		runAEADServer(*addr)
	case "aead-client":
		runAEADClient(*addr, *iters)
	case "dtls-server":
		runDTLSServer(*addr, *suite)
	case "dtls-client":
		runDTLSClient(*addr, *suite, *hsIters, *iters)
	default:
		fmt.Fprintf(os.Stderr, "unknown mode: %s\n", *mode)
		os.Exit(2)
	}
}
