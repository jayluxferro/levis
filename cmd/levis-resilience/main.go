// Command levis-resilience runs the Levis stress matrix — the
// deterministic set of flow scenarios shared across the TypeScript,
// Python, and Go implementations — and prints the matrix as JSON.
//
// The output schema is structurally identical to the Python
// resilience.py runner (SPEC-levis-unification.md §3):
//
//	{
//	  "generated_at": ...,
//	  "scenario_count": 8,
//	  "scenarios": [ {scenario, description, outcome, status, error,
//	                  retry_count, metrics} ],
//	  "summary": {"completed":..., "rejected":..., "timed_out":...},
//	  "loss_sweep": {...},
//	  "transport_profile": {...},
//	  "manuscript_summary": {...}
//	}
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"time"

	"github.com/jayluxferro/levis/v2"
)

const contentName = "ndn/local/sensor"

// timedPacket is a packet observed at a fixed simulation tick.
type timedPacket struct {
	pkt  *v2.LevisPacket
	tick int
}

// scenario is a deterministic sequence of timed observations.
type scenario struct {
	name         string
	description  string
	packets      []timedPacket
	timeoutSteps int
	maxRetries   int
}

// ---------------------------------------------------------------------
// scenarios
// ---------------------------------------------------------------------

func buildLossBudgetScenario(lossBudget int) *scenario {
	seq := 20 + lossBudget
	flowID := v2.FixtureFlowID(seq, "")
	s := &scenario{
		name:         fmt.Sprintf("loss_budget_%d", lossBudget),
		description:  fmt.Sprintf("Deterministic stress case with %d consecutive response losses before recovery or timeout.", lossBudget),
		timeoutSteps: 3,
		maxRetries:   2,
	}
	s.packets = append(s.packets, timedPacket{
		pkt:  v2.BuildRequest(contentName, uint32(seq), "telemetry/latest", flowID),
		tick: 1,
	})
	currentTick := 1
	for range lossBudget {
		currentTick += 4 // retry interval
		s.packets = append(s.packets, timedPacket{
			pkt:  v2.BuildRequest(contentName, uint32(seq), "telemetry/latest", flowID),
			tick: currentTick,
		})
	}
	if lossBudget <= 2 {
		s.packets = append(s.packets,
			timedPacket{pkt: v2.BuildResponse(contentName, uint32(seq), "temperature=25.0", flowID), tick: currentTick + 1},
			timedPacket{pkt: v2.BuildAck(contentName, uint32(seq), flowID), tick: currentTick + 2},
		)
	}
	return s
}

func buildStressScenarios() []*scenario {
	scenarios := []*scenario{}
	for budget := 0; budget < 4; budget++ {
		scenarios = append(scenarios, buildLossBudgetScenario(budget))
	}
	scenarios = append(scenarios,
		&scenario{
			name:         "reordered_ack_after_retry",
			description:  "After one retry, an ACK arriving before the response is rejected.",
			timeoutSteps: 3,
			maxRetries:   2,
			packets: []timedPacket{
				{pkt: v2.BuildRequest(contentName, 30, "telemetry/latest", v2.FixtureFlowID(30, "")), tick: 1},
				{pkt: v2.BuildRequest(contentName, 30, "telemetry/latest", v2.FixtureFlowID(30, "")), tick: 5},
				{pkt: v2.BuildAck(contentName, 30, v2.FixtureFlowID(30, "")), tick: 6},
			},
		},
		&scenario{
			name:         "conflicting_duplicate_after_retry",
			description:  "After a retry succeeds, a conflicting duplicate response is rejected as poisoning.",
			timeoutSteps: 3,
			maxRetries:   2,
			packets: []timedPacket{
				{pkt: v2.BuildRequest(contentName, 31, "telemetry/latest", v2.FixtureFlowID(31, "")), tick: 1},
				{pkt: v2.BuildRequest(contentName, 31, "telemetry/latest", v2.FixtureFlowID(31, "")), tick: 5},
				{pkt: v2.BuildResponse(contentName, 31, "temperature=25.0", v2.FixtureFlowID(31, "")), tick: 6},
				{pkt: v2.BuildResponse(contentName, 31, "temperature=99.0", v2.FixtureFlowID(31, "")), tick: 7},
			},
		},
		&scenario{
			name:         "stale_replayed_response_after_completion",
			description:  "A response replayed after the flow completed is rejected from the bounded completed-flow cache.",
			timeoutSteps: 3,
			maxRetries:   2,
			packets: []timedPacket{
				{pkt: v2.BuildRequest(contentName, 32, "telemetry/latest", v2.FixtureFlowID(32, "a")), tick: 1},
				{pkt: v2.BuildResponse(contentName, 32, "temperature=25.0", v2.FixtureFlowID(32, "a")), tick: 2},
				{pkt: v2.BuildAck(contentName, 32, v2.FixtureFlowID(32, "a")), tick: 3},
				{pkt: v2.BuildResponse(contentName, 32, "temperature=25.0", v2.FixtureFlowID(32, "a")), tick: 4},
			},
		},
		&scenario{
			name:         "stale_response_old_flow_against_seq_reuse",
			description:  "A stale response from an older completed flow is rejected even when a new flow reuses the same sequence with a distinct identity.",
			timeoutSteps: 3,
			maxRetries:   2,
			packets: []timedPacket{
				{pkt: v2.BuildRequest(contentName, 33, "telemetry/latest", v2.FixtureFlowID(33, "a")), tick: 1},
				{pkt: v2.BuildResponse(contentName, 33, "temperature=25.0", v2.FixtureFlowID(33, "a")), tick: 2},
				{pkt: v2.BuildAck(contentName, 33, v2.FixtureFlowID(33, "a")), tick: 3},
				{pkt: v2.BuildRequest(contentName, 33, "telemetry/latest", v2.FixtureFlowID(33, "b")), tick: 4},
				{pkt: v2.BuildResponse(contentName, 33, "temperature=25.0", v2.FixtureFlowID(33, "a")), tick: 5},
			},
		},
	)
	return scenarios
}

// ---------------------------------------------------------------------
// metrics
// ---------------------------------------------------------------------

func packetKind(pkt *v2.LevisPacket) string {
	switch pkt.MsgType {
	case v2.DiscoveryRequest, v2.DiscoveryResponse:
		return "discovery"
	case v2.Request:
		return "request"
	case v2.Response:
		return "response"
	case v2.Acknowledgment:
		return "ack"
	default:
		return fmt.Sprintf("type_%d", pkt.MsgType)
	}
}

func payloadOf(pkt *v2.LevisPacket) map[string]any {
	var payload map[string]any
	_ = json.Unmarshal(pkt.OptionalData, &payload)
	return payload
}

// wireMetrics measures the Levis binary wire size against a canonical
// JSON reference of the same packet (mirrors the Python runner).
type wireMetrics struct {
	Kind           string  `json:"kind"`
	JSONBytes      int     `json:"json_bytes"`
	BinaryBytes    int     `json:"binary_bytes"`
	BytesSaved     int     `json:"bytes_saved"`
	ReductionRatio float64 `json:"reduction_ratio"`
}

func packetWireMetrics(pkt *v2.LevisPacket) wireMetrics {
	binaryBytes := len(wireOf(pkt))
	ref, err := json.Marshal(map[string]any{
		"kind":    packetKind(pkt),
		"name":    fmt.Sprintf("%x", pkt.NdnPayloadHash),
		"seq":     pkt.SeqNum,
		"payload": payloadOf(pkt),
	})
	if err != nil {
		ref = nil
	}
	jsonBytes := len(ref)
	bytesSaved := jsonBytes - binaryBytes
	ratio := 0.0
	if jsonBytes > 0 {
		ratio = round4(float64(bytesSaved) / float64(jsonBytes))
	}
	return wireMetrics{
		Kind:           packetKind(pkt),
		JSONBytes:      jsonBytes,
		BinaryBytes:    binaryBytes,
		BytesSaved:     bytesSaved,
		ReductionRatio: ratio,
	}
}

func wireOf(pkt *v2.LevisPacket) []byte {
	wire, err := pkt.MarshalBinary()
	if err != nil {
		return nil
	}
	return wire
}

// round4 and round3 mirror Python's round(x, n): round-half-to-even
// (banker's rounding), matching the reference JSON digit-for-digit.
func round4(v float64) float64 { return math.RoundToEven(v*10000) / 10000 }
func round3(v float64) float64 { return math.RoundToEven(v*1000) / 1000 }

type scenarioWireMetrics struct {
	Scenario        string  `json:"scenario"`
	JSONWireBytes   int     `json:"json_wire_bytes"`
	BinaryWireBytes int     `json:"binary_wire_bytes"`
	BytesSaved      int     `json:"bytes_saved"`
	ReductionRatio  float64 `json:"reduction_ratio"`
}

func scenarioWireMetricsFor(s *scenario) scenarioWireMetrics {
	jsonTotal, binaryTotal := 0, 0
	for _, tp := range s.packets {
		m := packetWireMetrics(tp.pkt)
		jsonTotal += m.JSONBytes
		binaryTotal += m.BinaryBytes
	}
	bytesSaved := jsonTotal - binaryTotal
	ratio := 0.0
	if jsonTotal > 0 {
		ratio = round4(float64(bytesSaved) / float64(jsonTotal))
	}
	return scenarioWireMetrics{
		Scenario:        s.name,
		JSONWireBytes:   jsonTotal,
		BinaryWireBytes: binaryTotal,
		BytesSaved:      bytesSaved,
		ReductionRatio:  ratio,
	}
}

// scenarioMetrics mirrors the Python _scenario_metrics.
type scenarioMetrics struct {
	PacketCount            int    `json:"packet_count"`
	FirstTick              *int   `json:"first_tick"`
	LastTick               *int   `json:"last_tick"`
	ElapsedTicks           *int   `json:"elapsed_ticks"`
	FirstRequestTick       *int   `json:"first_request_tick"`
	FirstResponseTick      *int   `json:"first_response_tick"`
	AckTick                *int   `json:"ack_tick"`
	ResponseLatencyTicks   *int   `json:"response_latency_ticks"`
	CompletionLatencyTicks *int   `json:"completion_latency_ticks"`
	TerminalStatus         string `json:"terminal_status"`
}

func scenarioMetricsFor(s *scenario, outcome, status string) scenarioMetrics {
	ticks := make([]int, 0, len(s.packets))
	var requestTicks, responseTicks, ackTicks []int
	for _, tp := range s.packets {
		ticks = append(ticks, tp.tick)
		switch tp.pkt.MsgType {
		case v2.Request:
			requestTicks = append(requestTicks, tp.tick)
		case v2.Response:
			responseTicks = append(responseTicks, tp.tick)
		case v2.Acknowledgment:
			ackTicks = append(ackTicks, tp.tick)
		}
	}

	firstTick, lastTick := firstOrNil(ticks), lastOrNil(ticks)
	firstRequest := firstOrNil(requestTicks)
	firstResponse := firstOrNil(responseTicks)
	ackTick := firstOrNil(ackTicks)

	var elapsed *int
	switch {
	case firstRequest != nil && lastTick != nil:
		elapsed = intDiff(lastTick, firstRequest)
	case firstTick != nil && lastTick != nil:
		elapsed = intDiff(lastTick, firstTick)
	}

	var completionLatency *int
	if outcome == "completed" && firstRequest != nil && ackTick != nil {
		completionLatency = intDiff(ackTick, firstRequest)
	}
	var responseLatency *int
	if firstRequest != nil && firstResponse != nil {
		responseLatency = intDiff(firstResponse, firstRequest)
	}

	return scenarioMetrics{
		PacketCount:            len(s.packets),
		FirstTick:              firstTick,
		LastTick:               lastTick,
		ElapsedTicks:           elapsed,
		FirstRequestTick:       firstRequest,
		FirstResponseTick:      firstResponse,
		AckTick:                ackTick,
		ResponseLatencyTicks:   responseLatency,
		CompletionLatencyTicks: completionLatency,
		TerminalStatus:         status,
	}
}

func firstOrNil(values []int) *int {
	if len(values) == 0 {
		return nil
	}
	v := values[0]
	return &v
}

func lastOrNil(values []int) *int {
	if len(values) == 0 {
		return nil
	}
	v := values[len(values)-1]
	return &v
}

func intDiff(a, b *int) *int {
	if a == nil || b == nil {
		return nil
	}
	v := *a - *b
	return &v
}

// retryCount counts requests whose flow_id was already seen.
func retryCount(s *scenario) int {
	seen := map[string]bool{}
	count := 0
	for _, tp := range s.packets {
		if tp.pkt.MsgType != v2.Request {
			continue
		}
		flowID, _ := payloadOf(tp.pkt)["flow_id"].(string)
		if flowID != "" {
			if seen[flowID] {
				count++
			} else {
				seen[flowID] = true
			}
		}
	}
	return count
}

// ---------------------------------------------------------------------
// runner
// ---------------------------------------------------------------------

type scenarioResult struct {
	Scenario    string          `json:"scenario"`
	Description string          `json:"description"`
	Outcome     string          `json:"outcome"`
	Status      string          `json:"status"`
	Error       *string         `json:"error"`
	Metrics     scenarioMetrics `json:"metrics"`
	RetryCount  int             `json:"retry_count"`
}

func runScenario(s *scenario) scenarioResult {
	flow := v2.NewFlowState(v2.FlowStateConfig{
		TimeoutSteps: s.timeoutSteps,
		MaxRetries:   s.maxRetries,
	})
	var err error
	for _, tp := range s.packets {
		tick := tp.tick
		if err = flow.Observe(tp.pkt, &tick); err != nil {
			break
		}
	}

	outcome := "incomplete"
	switch {
	case err != nil:
		outcome = "rejected"
	case flow.Completed():
		outcome = "completed"
	}

	status := flow.Status()
	if status == "timed_out" {
		outcome = "timed_out"
	}

	var errText *string
	if err != nil {
		text := err.Error()
		errText = &text
	}

	return scenarioResult{
		Scenario:    s.name,
		Description: s.description,
		Outcome:     outcome,
		Status:      status,
		Error:       errText,
		RetryCount:  retryCount(s),
		Metrics:     scenarioMetricsFor(s, outcome, status),
	}
}

// ---------------------------------------------------------------------
// matrix output
// ---------------------------------------------------------------------

type latencyTraceEntry struct {
	Scenario               string `json:"scenario"`
	LossBudget             int    `json:"loss_budget"`
	RetryCount             int    `json:"retry_count"`
	Outcome                string `json:"outcome"`
	CompletionLatencyTicks *int   `json:"completion_latency_ticks"`
	ResponseLatencyTicks   *int   `json:"response_latency_ticks"`
	PacketCount            int    `json:"packet_count"`
}

type manuscriptTableEntry struct {
	LossBudget             int    `json:"loss_budget"`
	Outcome                string `json:"outcome"`
	CompletionLatencyTicks *int   `json:"completion_latency_ticks"`
	ResponseLatencyTicks   *int   `json:"response_latency_ticks"`
	PacketCount            int    `json:"packet_count"`
}

type lossSweep struct {
	MaxConsecutiveLossesTolerated int                    `json:"max_consecutive_losses_tolerated"`
	TimeoutSteps                  int                    `json:"timeout_steps"`
	MaxRetries                    int                    `json:"max_retries"`
	LatencyTrace                  []latencyTraceEntry    `json:"latency_trace"`
	ManuscriptTable               []manuscriptTableEntry `json:"manuscript_table"`
}

type wireTraceEntry struct {
	Scenario        string  `json:"scenario"`
	LossBudget      int     `json:"loss_budget"`
	Outcome         string  `json:"outcome"`
	JSONWireBytes   int     `json:"json_wire_bytes"`
	BinaryWireBytes int     `json:"binary_wire_bytes"`
	BytesSaved      int     `json:"bytes_saved"`
	ReductionRatio  float64 `json:"reduction_ratio"`
}

type transportProfile struct {
	PacketEncodings             []wireMetrics    `json:"packet_encodings"`
	LossBudgetWireTrace         []wireTraceEntry `json:"loss_budget_wire_trace"`
	AverageJSONPacketBytes      float64          `json:"average_json_packet_bytes"`
	AverageBinaryPacketBytes    float64          `json:"average_binary_packet_bytes"`
	AverageBinaryReductionRatio float64          `json:"average_binary_reduction_ratio"`
}

type manuscriptSummary struct {
	CompletedScenarios           int      `json:"completed_scenarios"`
	TimedOutScenarios            int      `json:"timed_out_scenarios"`
	RejectedScenarios            int      `json:"rejected_scenarios"`
	AverageCompletedLatencyTicks *float64 `json:"average_completed_latency_ticks"`
	MaxCompletedLatencyTicks     *int     `json:"max_completed_latency_ticks"`
	AverageCompletedPacketCount  *float64 `json:"average_completed_packet_count"`
}

type matrixSummary struct {
	Completed int `json:"completed"`
	Rejected  int `json:"rejected"`
	TimedOut  int `json:"timed_out"`
}

type stressMatrix struct {
	GeneratedAt       string            `json:"generated_at"`
	ScenarioCount     int               `json:"scenario_count"`
	Scenarios         []scenarioResult  `json:"scenarios"`
	Summary           matrixSummary     `json:"summary"`
	LossSweep         lossSweep         `json:"loss_sweep"`
	TransportProfile  transportProfile  `json:"transport_profile"`
	ManuscriptSummary manuscriptSummary `json:"manuscript_summary"`
}

func runStressMatrix() stressMatrix {
	scenarios := buildStressScenarios()

	results := make([]scenarioResult, 0, len(scenarios))
	summary := matrixSummary{}
	maxConsecutiveLossesTolerated := 0
	var latencyTrace []latencyTraceEntry

	for _, s := range scenarios {
		result := runScenario(s)
		if result.Status == "timed_out" {
			result.Outcome = "timed_out"
		}
		switch result.Outcome {
		case "completed":
			summary.Completed++
		case "rejected":
			summary.Rejected++
		case "timed_out":
			summary.TimedOut++
		}

		if len(s.name) >= len("loss_budget_") && s.name[:len("loss_budget_")] == "loss_budget_" {
			if result.Outcome == "completed" && result.RetryCount > maxConsecutiveLossesTolerated {
				maxConsecutiveLossesTolerated = result.RetryCount
			}
			lossBudget := result.RetryCount
			latencyTrace = append(latencyTrace, latencyTraceEntry{
				Scenario:               s.name,
				LossBudget:             lossBudget,
				RetryCount:             result.RetryCount,
				Outcome:                result.Outcome,
				CompletionLatencyTicks: result.Metrics.CompletionLatencyTicks,
				ResponseLatencyTicks:   result.Metrics.ResponseLatencyTicks,
				PacketCount:            result.Metrics.PacketCount,
			})
		}
		results = append(results, result)
	}

	var completedLatencies []int
	var completedPacketCounts []int
	for _, r := range results {
		if r.Outcome != "completed" {
			continue
		}
		if r.Metrics.CompletionLatencyTicks != nil {
			completedLatencies = append(completedLatencies, *r.Metrics.CompletionLatencyTicks)
		}
		completedPacketCounts = append(completedPacketCounts, r.Metrics.PacketCount)
	}

	representative := []*v2.LevisPacket{
		v2.BuildDiscovery(contentName, 0),
		v2.BuildRequest(contentName, 41, "telemetry/latest", v2.FixtureFlowID(41, "")),
		v2.BuildResponse(contentName, 41, "temperature=25.0", v2.FixtureFlowID(41, "")),
		v2.BuildAck(contentName, 41, v2.FixtureFlowID(41, "")),
	}
	packetEncodings := make([]wireMetrics, 0, len(representative))
	jsonTotal, binaryTotal, ratioTotal := 0.0, 0.0, 0.0
	for _, pkt := range representative {
		m := packetWireMetrics(pkt)
		packetEncodings = append(packetEncodings, m)
		jsonTotal += float64(m.JSONBytes)
		binaryTotal += float64(m.BinaryBytes)
		ratioTotal += m.ReductionRatio
	}

	var wireTrace []wireTraceEntry
	for _, s := range scenarios {
		if len(s.name) < len("loss_budget_") || s.name[:len("loss_budget_")] != "loss_budget_" {
			continue
		}
		var matching *latencyTraceEntry
		for i := range latencyTrace {
			if latencyTrace[i].Scenario == s.name {
				matching = &latencyTrace[i]
				break
			}
		}
		if matching == nil {
			continue
		}
		wire := scenarioWireMetricsFor(s)
		wireTrace = append(wireTrace, wireTraceEntry{
			Scenario:        s.name,
			LossBudget:      matching.LossBudget,
			Outcome:         matching.Outcome,
			JSONWireBytes:   wire.JSONWireBytes,
			BinaryWireBytes: wire.BinaryWireBytes,
			BytesSaved:      wire.BytesSaved,
			ReductionRatio:  wire.ReductionRatio,
		})
	}

	manuscript := manuscriptSummary{
		CompletedScenarios: summary.Completed,
		TimedOutScenarios:  summary.TimedOut,
		RejectedScenarios:  summary.Rejected,
	}
	if len(completedLatencies) > 0 {
		sum := 0
		max := completedLatencies[0]
		for _, v := range completedLatencies {
			sum += v
			if v > max {
				max = v
			}
		}
		avg := round3(float64(sum) / float64(len(completedLatencies)))
		manuscript.AverageCompletedLatencyTicks = &avg
		manuscript.MaxCompletedLatencyTicks = &max
	}
	if len(completedPacketCounts) > 0 {
		sum := 0
		for _, v := range completedPacketCounts {
			sum += v
		}
		avg := round3(float64(sum) / float64(len(completedPacketCounts)))
		manuscript.AverageCompletedPacketCount = &avg
	}

	table := make([]manuscriptTableEntry, 0, len(latencyTrace))
	for _, entry := range latencyTrace {
		table = append(table, manuscriptTableEntry{
			LossBudget:             entry.LossBudget,
			Outcome:                entry.Outcome,
			CompletionLatencyTicks: entry.CompletionLatencyTicks,
			ResponseLatencyTicks:   entry.ResponseLatencyTicks,
			PacketCount:            entry.PacketCount,
		})
	}

	n := float64(len(packetEncodings))
	return stressMatrix{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		ScenarioCount: len(results),
		Scenarios:     results,
		Summary:       summary,
		LossSweep: lossSweep{
			MaxConsecutiveLossesTolerated: maxConsecutiveLossesTolerated,
			TimeoutSteps:                  3,
			MaxRetries:                    2,
			LatencyTrace:                  latencyTrace,
			ManuscriptTable:               table,
		},
		TransportProfile: transportProfile{
			PacketEncodings:             packetEncodings,
			LossBudgetWireTrace:         wireTrace,
			AverageJSONPacketBytes:      round3(jsonTotal / n),
			AverageBinaryPacketBytes:    round3(binaryTotal / n),
			AverageBinaryReductionRatio: round4(ratioTotal / n),
		},
		ManuscriptSummary: manuscript,
	}
}

func main() {
	outPath := flag.String("out", "", "write the JSON matrix to this file (default: stdout)")
	flag.Parse()

	matrix := runStressMatrix()
	encoded, err := json.MarshalIndent(matrix, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "levis-resilience: %v\n", err)
		os.Exit(1)
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, encoded, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "levis-resilience: %v\n", err)
			os.Exit(1)
		}
		return
	}
	fmt.Println(string(encoded))
}
