// Command levis-bench provides a minimal TCP echo server, latency/throughput
// client, and crypto-primitive microbenchmark for containerized and embedded
// Linux evaluation of Levis v2.
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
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

	v2 "github.com/jayluxferro/levis/v2"
)

const defaultSecret = "levis-container-bench-secret"
const defaultChannel = "lan-a"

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

func runServer(addr string, auth bool) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Fprintf(os.Stderr, "levis-bench server listening on %s (auth=%v)\n", addr, auth)
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleConn(conn, auth)
	}
}

func handleConn(conn net.Conn, auth bool) {
	defer conn.Close()
	var ch *v2.AuthenticatedChannel
	if auth {
		ch = v2.NewAuthenticatedChannel([]byte(defaultSecret), defaultChannel, 64)
	}
	for {
		frame, err := readFrame(conn)
		if err != nil {
			return
		}
		var pkt *v2.LevisPacket
		if auth {
			pkt, err = ch.Decode(frame)
		} else {
			pkt, err = v2.ParsePacket(frame)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode error: %v\n", err)
			return
		}
		var payload map[string]any
		_ = json.Unmarshal(pkt.OptionalData, &payload)
		flowID, _ := payload["flow_id"].(string)
		if flowID == "" {
			flowID = "echo-flow"
		}
		interest, _ := payload["interest"].(string)
		resp := v2.BuildResponse("ndn/local/sensor", pkt.SeqNum, interest, flowID)
		var out []byte
		if auth {
			out, err = ch.Encode(resp, "")
		} else {
			out, err = resp.MarshalBinary()
		}
		if err != nil {
			return
		}
		if err := writeFrame(conn, out); err != nil {
			return
		}
	}
}

type sizeResult struct {
	PayloadBytes int     `json:"payload_bytes"`
	WireBytes    int     `json:"wire_bytes"`
	Iterations   int     `json:"iterations"`
	MeanMs       float64 `json:"mean_ms"`
	P50Ms        float64 `json:"p50_ms"`
	P95Ms        float64 `json:"p95_ms"`
	MinMs        float64 `json:"min_ms"`
	MaxMs        float64 `json:"max_ms"`
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}

func runClient(addr string, auth bool, iterations int, sizes []int) error {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	var ch *v2.AuthenticatedChannel
	if auth {
		ch = v2.NewAuthenticatedChannel([]byte(defaultSecret), defaultChannel, 64)
	}

	results := make([]sizeResult, 0, len(sizes))
	for _, sz := range sizes {
		data := strings.Repeat("x", sz)
		samples := make([]float64, 0, iterations)
		var wireBytes int

		// Warmup
		for w := 0; w < 5; w++ {
			req := v2.BuildRequest("ndn/local/sensor", uint32(w+1), data, fmt.Sprintf("warm-%d-%d", sz, w))
			var wire []byte
			if auth {
				wire, err = ch.Encode(req, "")
			} else {
				wire, err = req.MarshalBinary()
			}
			if err != nil {
				return err
			}
			if err := writeFrame(conn, wire); err != nil {
				return err
			}
			reply, err := readFrame(conn)
			if err != nil {
				return err
			}
			if auth {
				_, err = ch.Decode(reply)
			} else {
				_, err = v2.ParsePacket(reply)
			}
			if err != nil {
				return err
			}
		}

		for i := 0; i < iterations; i++ {
			req := v2.BuildRequest("ndn/local/sensor", uint32(i+1), data, fmt.Sprintf("f-%d-%d", sz, i))
			t0 := time.Now()
			var wire []byte
			if auth {
				wire, err = ch.Encode(req, "")
			} else {
				wire, err = req.MarshalBinary()
			}
			if err != nil {
				return err
			}
			wireBytes = len(wire)
			if err := writeFrame(conn, wire); err != nil {
				return err
			}
			reply, err := readFrame(conn)
			if err != nil {
				return err
			}
			if auth {
				_, err = ch.Decode(reply)
			} else {
				_, err = v2.ParsePacket(reply)
			}
			if err != nil {
				return err
			}
			dtMs := float64(time.Since(t0).Nanoseconds()) / 1e6
			samples = append(samples, dtMs)
		}

		sort.Float64s(samples)
		sum := 0.0
		for _, s := range samples {
			sum += s
		}
		results = append(results, sizeResult{
			PayloadBytes: sz,
			WireBytes:    wireBytes,
			Iterations:   iterations,
			MeanMs:       sum / float64(len(samples)),
			P50Ms:        percentile(samples, 0.50),
			P95Ms:        percentile(samples, 0.95),
			MinMs:        samples[0],
			MaxMs:        samples[len(samples)-1],
		})
	}

	rss, hwm := readProcRSSMB()
	out := map[string]any{
		"runtime":  "go",
		"target":   addr,
		"auth":     auth,
		"rss_mb":   rss,
		"peak_mb":  hwm,
		"results":  results,
	}
	enc, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(enc))
	return nil
}

func runMicrobench(iterations int) {
	header37 := make([]byte, 37)
	for i := range header37 {
		header37[i] = byte(i + 1)
	}
	nameBytes := []byte("ndn/local/sensor/temperature")
	secret := []byte(defaultSecret)

	// 1. RFC 1071 checksum over 37-byte header
	t0 := time.Now()
	var sink16 uint16
	for i := 0; i < iterations; i++ {
		sink16 ^= v2.InternetChecksum16(header37)
	}
	csumNs := float64(time.Since(t0).Nanoseconds()) / float64(iterations)

	// 2. SHA-256 over 37-byte header
	t0 = time.Now()
	var sink32 [32]byte
	for i := 0; i < iterations; i++ {
		sink32 = sha256.Sum256(header37)
	}
	sha256Ns := float64(time.Since(t0).Nanoseconds()) / float64(iterations)

	// 3. Blake2b-224 over content name
	t0 = time.Now()
	var sink28 [28]byte
	for i := 0; i < iterations; i++ {
		sink28 = v2.Blake2b224(nameBytes)
	}
	blake2bNs := float64(time.Since(t0).Nanoseconds()) / float64(iterations)

	// 4. HMAC-SHA256 over 150-byte canonical envelope payload
	envPayload := make([]byte, 150)
	t0 = time.Now()
	var macOut []byte
	for i := 0; i < iterations; i++ {
		m := hmac.New(sha256.New, secret)
		m.Write(envPayload)
		macOut = m.Sum(nil)
	}
	hmacNs := float64(time.Since(t0).Nanoseconds()) / float64(iterations)

	// 5. Full Levis packet encode + decode
	pkt := v2.BuildRequest("ndn/local/sensor/temperature", 7, "telemetry/latest", "flow-7")
	t0 = time.Now()
	for i := 0; i < iterations; i++ {
		w, _ := pkt.MarshalBinary()
		_, _ = v2.ParsePacket(w)
	}
	codecNs := float64(time.Since(t0).Nanoseconds()) / float64(iterations)

	rss, hwm := readProcRSSMB()
	out := map[string]any{
		"runtime":          "go",
		"iterations":       iterations,
		"rfc1071_37b_ns":   csumNs,
		"sha256_37b_ns":    sha256Ns,
		"blake2b224_ns":    blake2bNs,
		"hmac_sha256_ns":   hmacNs,
		"levis_codec_rt_ns": codecNs,
		"speedup_rfc1071_vs_sha256": sha256Ns / csumNs,
		"rss_mb":           rss,
		"peak_mb":          hwm,
		"_sink":            int(sink16) + int(sink32[0]) + int(sink28[0]) + int(macOut[0]),
	}
	enc, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(enc))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: levis-bench <server|client|microbench> [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	addr := fs.String("addr", ":5681", "address host:port")
	auth := fs.Bool("auth", false, "enable AuthenticatedChannel")
	iters := fs.Int("iterations", 200, "iterations per payload size")
	sizesStr := fs.String("sizes", "0,64,256,512,1024", "comma-separated payload sizes")
	_ = fs.Parse(os.Args[2:])

	switch cmd {
	case "server":
		if err := runServer(*addr, *auth); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "client":
		var sizes []int
		for _, s := range strings.Split(*sizesStr, ",") {
			v, err := strconv.Atoi(strings.TrimSpace(s))
			if err == nil {
				sizes = append(sizes, v)
			}
		}
		if err := runClient(*addr, *auth, *iters, sizes); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "microbench":
		runMicrobench(*iters)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		os.Exit(2)
	}
}
