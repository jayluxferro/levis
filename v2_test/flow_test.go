package v2_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jayluxferro/levis/v2"
)

const testContentName = "ndn/local/sensor"

// flowOp describes one observation in a scenario. The flow identity
// is FixtureFlowID(seq, flow) — deterministic and shared across
// request/response/ack steps that name the same flow suffix.
type flowOp struct {
	kind        string // "discovery" | "request" | "response" | "ack" | "check"
	seq         uint32
	flow        string // suffix for the fixture flow id
	name        string // content name; defaults to testContentName
	interest    string // request payload override
	data        string // response payload override
	tick        *int
	wantErr     string // expected error substring; empty means success
	wantTimeout bool   // error must wrap v2.ErrFlowTimedOut
	// "check" op expectations:
	wantStatus    string
	wantCompleted bool
}

func intPtr(v int) *int { return &v }

type flowCase struct {
	name string
	rule int
	cfg  v2.FlowStateConfig
	ops  []flowOp
}

// runFlowCase drives a fresh FlowState through the ops and returns
// the final status and completion flag. Errors are asserted inline.
func runFlowCase(t *testing.T, tc flowCase) (string, bool) {
	t.Helper()
	fs := v2.NewFlowState(tc.cfg)
	for i, op := range tc.ops {
		name := op.name
		if name == "" {
			name = testContentName
		}
		flowID := v2.FixtureFlowID(int(op.seq), op.flow)

		if op.kind == "check" {
			if got := fs.Status(); got != op.wantStatus {
				t.Fatalf("step %d: status = %q, want %q", i, got, op.wantStatus)
			}
			if got := fs.Completed(); got != op.wantCompleted {
				t.Fatalf("step %d: completed = %t, want %t", i, got, op.wantCompleted)
			}
			continue
		}

		var pkt *v2.LevisPacket
		switch op.kind {
		case "discovery":
			pkt = v2.BuildDiscovery(name, op.seq)
		case "request":
			interest := op.interest
			if interest == "" {
				interest = "telemetry/latest"
			}
			pkt = v2.BuildRequest(name, op.seq, interest, flowID)
		case "response":
			data := op.data
			if data == "" {
				data = "temperature=25.0"
			}
			pkt = v2.BuildResponse(name, op.seq, data, flowID)
		case "ack":
			pkt = v2.BuildAck(name, op.seq, flowID)
		default:
			t.Fatalf("step %d: unknown op kind %q", i, op.kind)
		}

		err := fs.Observe(pkt, op.tick)
		if op.wantErr != "" {
			if err == nil {
				t.Fatalf("step %d (%s): expected error containing %q, got nil", i, op.kind, op.wantErr)
			}
			if op.wantTimeout && !errors.Is(err, v2.ErrFlowTimedOut) {
				t.Fatalf("step %d: expected ErrFlowTimedOut, got %v", i, err)
			}
			if !strings.Contains(err.Error(), op.wantErr) {
				t.Fatalf("step %d: error %q does not contain %q", i, err, op.wantErr)
			}
		} else if err != nil {
			t.Fatalf("step %d (%s): unexpected error: %v", i, op.kind, err)
		}
	}
	return fs.Status(), fs.Completed()
}

func TestFlowStateRules(t *testing.T) {
	cases := []flowCase{
		{
			name: "rule_1_first_request_binds",
			rule: 1,
			ops: []flowOp{
				{kind: "check", wantStatus: "idle"},
				{kind: "request", seq: 3, flow: "a"},
				{kind: "check", wantStatus: "awaiting_response"},
			},
		},
		{
			name: "rule_2_matching_response",
			rule: 2,
			ops: []flowOp{
				{kind: "request", seq: 3, flow: "a"},
				{kind: "response", seq: 3, flow: "a"},
				{kind: "check", wantStatus: "awaiting_ack"},
			},
		},
		{
			name: "rule_3_matching_ack",
			rule: 3,
			ops: []flowOp{
				{kind: "request", seq: 3, flow: "a"},
				{kind: "response", seq: 3, flow: "a"},
				{kind: "ack", seq: 3, flow: "a"},
				{kind: "check", wantStatus: "completed", wantCompleted: true},
			},
		},
		{
			name: "rule_4_duplicate_request_tolerated",
			rule: 4,
			ops: []flowOp{
				{kind: "request", seq: 4, flow: "a"},
				{kind: "request", seq: 4, flow: "a"},
				{kind: "check", wantStatus: "awaiting_response"},
				// State is intact: the flow still completes normally.
				{kind: "response", seq: 4, flow: "a"},
				{kind: "ack", seq: 4, flow: "a"},
				{kind: "check", wantStatus: "completed", wantCompleted: true},
			},
		},
		{
			name: "rule_5_duplicate_request_conflict",
			rule: 5,
			ops: []flowOp{
				{kind: "request", seq: 5, flow: "a"},
				// Same seq + flow but a different interest changes the
				// request fingerprint -> reject.
				{kind: "request", seq: 5, flow: "a", interest: "telemetry/different", wantErr: "does not match the original request binding"},
			},
		},
		{
			name: "rule_6_retry_after_response",
			rule: 6,
			ops: []flowOp{
				{kind: "request", seq: 6, flow: "a"},
				{kind: "response", seq: 6, flow: "a"},
				{kind: "request", seq: 6, flow: "a", wantErr: "retransmit request after the response arrived"},
			},
		},
		{
			name: "rule_7_retry_budget_exhausted",
			rule: 7,
			ops: []flowOp{
				{kind: "request", seq: 7, flow: "a"},
				{kind: "request", seq: 7, flow: "a"}, // retry 1 (0 < 2)
				{kind: "request", seq: 7, flow: "a"}, // retry 2 (1 < 2)
				{kind: "request", seq: 7, flow: "a", wantErr: "budget exhausted", wantTimeout: true},
				{kind: "check", wantStatus: "timed_out"},
			},
		},
		{
			name: "rule_8_no_activity_timeout",
			rule: 8,
			ops: []flowOp{
				{kind: "request", seq: 8, flow: "a", tick: intPtr(0)},
				// tick-lastActivity = 5-0 = 5 > 3 -> timeout.
				{kind: "response", seq: 8, flow: "a", tick: intPtr(5), wantErr: "exceeded timeout window", wantTimeout: true},
				{kind: "check", wantStatus: "timed_out"},
			},
		},
		{
			name: "rule_9_ack_before_response",
			rule: 9,
			ops: []flowOp{
				{kind: "request", seq: 9, flow: "a"},
				{kind: "ack", seq: 9, flow: "a", wantErr: "arrived before the active response"},
			},
		},
		{
			name: "rule_10_response_wrong_seq",
			rule: 10,
			ops: []flowOp{
				{kind: "request", seq: 10, flow: "a"},
				{kind: "response", seq: 99, flow: "a", wantErr: "does not match an active request sequence"},
			},
		},
		{
			name: "rule_11_response_wrong_flow",
			rule: 11,
			ops: []flowOp{
				{kind: "request", seq: 11, flow: "a"},
				{kind: "response", seq: 11, flow: "b", wantErr: "does not match the active flow identity"},
			},
		},
		{
			name: "rule_12_response_wrong_content_name",
			rule: 12,
			ops: []flowOp{
				{kind: "request", seq: 12, flow: "a"},
				{kind: "response", seq: 12, flow: "a", name: "ndn/local/other", wantErr: "does not match the active request content name"},
			},
		},
		{
			name: "rule_13_duplicate_response_same_payload",
			rule: 13,
			ops: []flowOp{
				{kind: "request", seq: 13, flow: "a"},
				{kind: "response", seq: 13, flow: "a"},
				{kind: "response", seq: 13, flow: "a"}, // benign duplicate
				{kind: "check", wantStatus: "awaiting_ack"},
				{kind: "ack", seq: 13, flow: "a"},
				{kind: "check", wantStatus: "completed", wantCompleted: true},
			},
		},
		{
			name: "rule_14_duplicate_response_conflict",
			rule: 14,
			ops: []flowOp{
				{kind: "request", seq: 14, flow: "a"},
				{kind: "response", seq: 14, flow: "a"},
				// Same seq/flow/name but different data changes the
				// response fingerprint -> possible poisoning.
				{kind: "response", seq: 14, flow: "a", data: "temperature=99.0", wantErr: "does not match the active payload"},
			},
		},
		{
			name: "rule_15_completed_flow_replay",
			rule: 15,
			ops: []flowOp{
				{kind: "request", seq: 15, flow: "a"},
				{kind: "response", seq: 15, flow: "a"},
				{kind: "ack", seq: 15, flow: "a"},
				{kind: "check", wantStatus: "completed", wantCompleted: true},
				// A response replayed for the completed flow id is
				// rejected from the bounded cache.
				{kind: "response", seq: 15, flow: "a", wantErr: "completed flow identity replay"},
			},
		},
		{
			name: "rule_16_stale_response_after_seq_reuse",
			rule: 16,
			ops: []flowOp{
				{kind: "request", seq: 16, flow: "a"},
				{kind: "response", seq: 16, flow: "a"},
				{kind: "ack", seq: 16, flow: "a"},
				// New flow reuses the same sequence with a distinct id.
				{kind: "request", seq: 16, flow: "b"},
				// A stale response from the completed flow is rejected.
				{kind: "response", seq: 16, flow: "a", wantErr: "completed flow identity replay"},
			},
		},
		{
			name: "rule_17_discovery_passthrough",
			rule: 17,
			ops: []flowOp{
				{kind: "check", wantStatus: "idle"},
				{kind: "discovery", seq: 0},
				{kind: "check", wantStatus: "idle"},
				{kind: "request", seq: 17, flow: "a"},
				{kind: "discovery", seq: 1},
				{kind: "check", wantStatus: "awaiting_response"},
				{kind: "response", seq: 17, flow: "a"},
				{kind: "ack", seq: 17, flow: "a"},
				{kind: "check", wantStatus: "completed", wantCompleted: true},
			},
		},
		{
			name: "rule_18_new_request_after_timeout",
			rule: 18,
			ops: []flowOp{
				{kind: "request", seq: 18, flow: "a", tick: intPtr(0)},
				{kind: "response", seq: 18, flow: "a", tick: intPtr(9), wantErr: "exceeded timeout window", wantTimeout: true},
				{kind: "check", wantStatus: "timed_out"},
				// A new request after the timeout resets the state
				// machine and is accepted.
				{kind: "request", seq: 18, flow: "b"},
				{kind: "check", wantStatus: "awaiting_response"},
				{kind: "response", seq: 18, flow: "b"},
				{kind: "ack", seq: 18, flow: "b"},
				{kind: "check", wantStatus: "completed", wantCompleted: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runFlowCase(t, tc)
		})
	}
}

func TestForceTimeout(t *testing.T) {
	fs := v2.NewFlowState(v2.FlowStateConfig{})
	req := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	if err := fs.Observe(req, intPtr(0)); err != nil {
		t.Fatalf("Observe(request): %v", err)
	}

	// Inside the window (3-0 = 3, not > 3): no timeout.
	if err := fs.ForceTimeout(3); err != nil {
		t.Fatalf("ForceTimeout(3) = %v, want nil", err)
	}
	if fs.Status() != "awaiting_response" {
		t.Fatalf("status = %q, want awaiting_response", fs.Status())
	}

	// Outside the window (4-0 = 4 > 3): timeout.
	err := fs.ForceTimeout(4)
	if err == nil {
		t.Fatal("ForceTimeout(4) = nil, want timeout error")
	}
	if !errors.Is(err, v2.ErrFlowTimedOut) {
		t.Fatalf("ForceTimeout(4) error %v does not wrap ErrFlowTimedOut", err)
	}
	if fs.Status() != "timed_out" {
		t.Fatalf("status = %q, want timed_out", fs.Status())
	}
}

func TestTimeoutWindowBoundary(t *testing.T) {
	fs := v2.NewFlowState(v2.FlowStateConfig{})
	req := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	if err := fs.Observe(req, intPtr(0)); err != nil {
		t.Fatalf("Observe(request): %v", err)
	}
	// Exactly timeoutSteps ticks later is still inside the window.
	resp := v2.BuildResponse(testContentName, 1, "temperature=25.0", v2.FixtureFlowID(1, ""))
	if err := fs.Observe(resp, intPtr(3)); err != nil {
		t.Fatalf("Observe(response @3) = %v, want nil", err)
	}
	// The response touched the clock; the ack must be measured from it.
	ack := v2.BuildAck(testContentName, 1, v2.FixtureFlowID(1, ""))
	if err := fs.Observe(ack, intPtr(6)); err != nil {
		t.Fatalf("Observe(ack @6) = %v, want nil", err)
	}
	if !fs.Completed() {
		t.Fatal("flow did not complete")
	}
}

func TestCompletedCacheEviction(t *testing.T) {
	fs := v2.NewFlowState(v2.FlowStateConfig{CompletedCacheSize: 2})

	complete := func(seq uint32, suffix string) {
		t.Helper()
		flowID := v2.FixtureFlowID(int(seq), suffix)
		req := v2.BuildRequest(testContentName, seq, "telemetry/latest", flowID)
		resp := v2.BuildResponse(testContentName, seq, "temperature=25.0", flowID)
		ack := v2.BuildAck(testContentName, seq, flowID)
		for _, pkt := range []*v2.LevisPacket{req, resp, ack} {
			if err := fs.Observe(pkt, nil); err != nil {
				t.Fatalf("Observe: %v", err)
			}
		}
	}

	complete(1, "") // cache: [flow-1]
	complete(2, "") // cache: [flow-1, flow-2]
	complete(3, "") // cache: [flow-2, flow-3] — flow-1 evicted

	// flow-1 was evicted, so a brand-new flow may reuse it.
	req := v2.BuildRequest(testContentName, 10, "telemetry/latest", v2.FixtureFlowID(1, ""))
	if err := fs.Observe(req, nil); err != nil {
		t.Fatalf("Observe(request with evicted flow id) = %v, want nil", err)
	}

	// flow-2 is still cached and must be rejected as a replay.
	stale := v2.BuildResponse(testContentName, 10, "temperature=25.0", v2.FixtureFlowID(2, ""))
	err := fs.Observe(stale, nil)
	if err == nil {
		t.Fatal("Observe(stale response with cached flow id) = nil, want replay rejection")
	}
	if !strings.Contains(err.Error(), "completed flow identity replay") {
		t.Fatalf("error = %q, want completed flow replay", err)
	}
}

func TestObserveRejectsBadChecksum(t *testing.T) {
	fs := v2.NewFlowState(v2.FlowStateConfig{})
	pkt := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	pkt.SeqNum = 2 // stale field without re-finalizing the checksum
	err := fs.Observe(pkt, nil)
	if err == nil {
		t.Fatal("Observe accepted a packet with a stale checksum")
	}
	if !strings.Contains(err.Error(), "checksum verification failed") {
		t.Fatalf("error = %q, want checksum verification failure", err)
	}
}

func TestObserveRejectsInvalidJSON(t *testing.T) {
	fs := v2.NewFlowState(v2.FlowStateConfig{})
	pkt := &v2.LevisPacket{
		NdnPayloadHash: v2.ContentHash(testContentName),
		MsgType:        v2.Request,
		SeqNum:         1,
		SeqLen:         1,
		OptionalData:   []byte(`not json`),
	}
	if _, err := pkt.MarshalBinary(); err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	err := fs.Observe(pkt, nil)
	if err == nil {
		t.Fatal("Observe accepted non-JSON payload")
	}
	if !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("error = %q, want JSON validation failure", err)
	}
}

func TestObserveRejectsMissingFlowID(t *testing.T) {
	fs := v2.NewFlowState(v2.FlowStateConfig{})
	pkt := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	// Strip the flow_id from the payload and re-finalize the checksum.
	var payload map[string]any
	if err := json.Unmarshal(pkt.OptionalData, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	delete(payload, "flow_id")
	stripped, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	pkt.OptionalData = stripped
	if _, err := pkt.MarshalBinary(); err != nil {
		t.Fatalf("re-finalize: %v", err)
	}

	err = fs.Observe(pkt, nil)
	if err == nil {
		t.Fatal("Observe accepted a request without flow_id")
	}
	if !strings.Contains(err.Error(), "missing a flow identity") {
		t.Fatalf("error = %q, want missing flow identity", err)
	}
}

func TestDiscoveryResponsePassesThrough(t *testing.T) {
	fs := v2.NewFlowState(v2.FlowStateConfig{})
	// DiscoveryResponse is a distinct wire type (1) from
	// DiscoveryRequest (0) and must also pass through.
	resp := v2.BuildDiscovery(testContentName, 0)
	resp.MsgType = v2.DiscoveryResponse
	if _, err := resp.MarshalBinary(); err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if err := fs.Observe(resp, nil); err != nil {
		t.Fatalf("Observe(DiscoveryResponse) = %v, want nil", err)
	}
	if fs.Status() != "idle" {
		t.Fatalf("status = %q, want idle", fs.Status())
	}
}

func TestStatusIdleForFreshState(t *testing.T) {
	fs := v2.NewFlowState(v2.FlowStateConfig{})
	if fs.Status() != "idle" {
		t.Fatalf("fresh FlowState status = %q, want idle", fs.Status())
	}
	if fs.Completed() {
		t.Fatal("fresh FlowState reported completed")
	}
}
