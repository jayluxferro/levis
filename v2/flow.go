package v2

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrFlowTimedOut marks observations that terminate an active flow
// because its timeout window or retransmission budget was exceeded.
// Timeout errors returned by Observe and ForceTimeout satisfy
// errors.Is(err, ErrFlowTimedOut), letting callers distinguish
// "timed_out" from "rejected" outcomes.
var ErrFlowTimedOut = errors.New("levis: flow timed out")

// flowTimeoutError carries the canonical timeout message while still
// matching ErrFlowTimedOut via errors.Is.
type flowTimeoutError struct {
	msg string
}

func (e *flowTimeoutError) Error() string { return e.msg }
func (e *flowTimeoutError) Is(target error) bool {
	return target == ErrFlowTimedOut
}

func newFlowTimeoutError(msg string) error {
	return &flowTimeoutError{msg: msg}
}

// FlowStateConfig configures a FlowState. Zero values fall back to
// the canonical defaults: TimeoutSteps=3, MaxRetries=2,
// CompletedCacheSize=8.
type FlowStateConfig struct {
	TimeoutSteps       int
	MaxRetries         int
	CompletedCacheSize int
}

const (
	defaultTimeoutSteps       = 3
	defaultMaxRetries         = 2
	defaultCompletedCacheSize = 8
)

// FlowState is a per-connection state machine for
// Request/Response/Acknowledgment flows implementing all 18 rules of
// SPEC-levis-unification.md §1.6. Flow identity lives inside the
// optionalData JSON payload ("flow_id" field), never in the fixed
// header.
type FlowState struct {
	lastRequestSeq           *uint32
	activeFlowID             string
	activeRequestName        [28]byte
	activeRequestNameSet     bool
	activeRequestFingerprint string
	responseSeen             bool
	completed                bool
	timeoutSteps             int
	maxRetries               int
	completedCacheSize       int
	retryCount               int
	lastActivityTick         *int
	timedOut                 bool
	responseFingerprint      string
	completedFlowIDs         []string
}

// NewFlowState creates a FlowState with the given configuration.
// Zero-valued fields use the canonical defaults.
func NewFlowState(cfg FlowStateConfig) *FlowState {
	fs := &FlowState{}
	fs.timeoutSteps = cfg.TimeoutSteps
	if fs.timeoutSteps <= 0 {
		fs.timeoutSteps = defaultTimeoutSteps
	}
	fs.maxRetries = cfg.MaxRetries
	if fs.maxRetries <= 0 {
		fs.maxRetries = defaultMaxRetries
	}
	fs.completedCacheSize = cfg.CompletedCacheSize
	if fs.completedCacheSize < 1 {
		fs.completedCacheSize = defaultCompletedCacheSize
	}
	return fs
}

// Status reports the current flow state: "idle", "awaiting_response",
// "awaiting_ack", "completed", or "timed_out".
func (fs *FlowState) Status() string {
	switch {
	case fs.completed:
		return "completed"
	case fs.timedOut:
		return "timed_out"
	case fs.lastRequestSeq == nil:
		return "idle"
	case fs.responseSeen:
		return "awaiting_ack"
	default:
		return "awaiting_response"
	}
}

// Completed reports whether the active flow has reached its terminal
// ACK state.
func (fs *FlowState) Completed() bool {
	return fs.completed
}

// ForceTimeout checks the timeout window at the given tick and marks
// the flow as timed out (returning ErrFlowTimedOut) if the window has
// been exceeded.
func (fs *FlowState) ForceTimeout(tick int) error {
	return fs.ensureNotTimedOut(&tick)
}

// Observe processes a decoded LevisPacket through the state machine.
// tick, when non-nil, advances the activity clock for timeout
// tracking. Invalid transitions and verification failures are
// returned as errors; timeout conditions wrap ErrFlowTimedOut.
func (fs *FlowState) Observe(pkt *LevisPacket, tick *int) error {
	if pkt == nil {
		return errors.New("levis: cannot observe a nil packet")
	}
	if err := fs.validateObservedPacket(pkt); err != nil {
		return err
	}

	// Rule 17: discovery packets pass through — never affect state.
	if pkt.MsgType == DiscoveryRequest || pkt.MsgType == DiscoveryResponse {
		return nil
	}

	flowID, err := fs.flowIdentity(pkt)
	if err != nil {
		return err
	}
	if err := fs.rejectCompletedReplay(flowID); err != nil {
		return err
	}

	switch pkt.MsgType {
	case Request:
		return fs.observeRequest(pkt, flowID, tick)
	case Response:
		return fs.observeResponse(pkt, flowID, tick)
	case Acknowledgment:
		return fs.observeAck(pkt, flowID, tick)
	default:
		return fmt.Errorf("Unsupported flow observation kind: %s", pkt.MsgType)
	}
}

// ---------------------------------------------------------------------
// validation helpers
// ---------------------------------------------------------------------

// validateObservedPacket verifies that the payload is a JSON object
// and that the stored internet checksum matches the header fields.
func (fs *FlowState) validateObservedPacket(pkt *LevisPacket) error {
	var payload map[string]any
	if err := json.Unmarshal(pkt.OptionalData, &payload); err != nil {
		return fmt.Errorf("packet payload is not valid JSON: %w", err)
	}
	if payload == nil {
		return errors.New("Packet payload must be a JSON object")
	}
	if computed := headerChecksum(pkt); computed != pkt.Checksum {
		return fmt.Errorf("Packet checksum verification failed: got 0x%04x, want 0x%04x", computed, pkt.Checksum)
	}
	return nil
}

// flowKindName returns the canonical flow-control kind name used in
// error messages ("Request", "Response", "Ack").
func flowKindName(pkt *LevisPacket) string {
	switch pkt.MsgType {
	case Request:
		return "Request"
	case Response:
		return "Response"
	case Acknowledgment:
		return "Ack"
	default:
		return pkt.MsgType.String()
	}
}

// flowIdentity extracts the "flow_id" from the optionalData JSON
// payload. Flow-control packets (Request/Response/Acknowledgment)
// must carry a non-empty flow identity.
func (fs *FlowState) flowIdentity(pkt *LevisPacket) (string, error) {
	switch pkt.MsgType {
	case Request, Response, Acknowledgment:
	default:
		return "", nil
	}
	var payload map[string]any
	// The payload was already validated as a JSON object by
	// validateObservedPacket; re-parse defensively.
	if err := json.Unmarshal(pkt.OptionalData, &payload); err != nil {
		return "", fmt.Errorf("%s packet is missing a flow identity", flowKindName(pkt))
	}
	flowID, _ := payload["flow_id"].(string)
	if flowID == "" {
		return "", fmt.Errorf("%s packet is missing a flow identity", flowKindName(pkt))
	}
	return flowID, nil
}

// rejectCompletedReplay rejects any packet whose flow identity is
// already cached as completed (rule 15).
func (fs *FlowState) rejectCompletedReplay(flowID string) error {
	for _, id := range fs.completedFlowIDs {
		if id == flowID {
			return errors.New("Packet matches a completed flow identity replay")
		}
	}
	return nil
}

// rememberCompletedFlow pushes the active flow identity into the
// bounded completed-flow cache, evicting the oldest entry when full.
func (fs *FlowState) rememberCompletedFlow() {
	if fs.activeFlowID == "" {
		return
	}
	fs.completedFlowIDs = append(fs.completedFlowIDs, fs.activeFlowID)
	overflow := len(fs.completedFlowIDs) - fs.completedCacheSize
	if overflow > 0 {
		fs.completedFlowIDs = fs.completedFlowIDs[overflow:]
	}
}

// resetActiveFlow clears all per-flow state (rule 18).
func (fs *FlowState) resetActiveFlow() {
	fs.lastRequestSeq = nil
	fs.activeFlowID = ""
	fs.activeRequestName = [28]byte{}
	fs.activeRequestNameSet = false
	fs.activeRequestFingerprint = ""
	fs.responseSeen = false
	fs.completed = false
	fs.retryCount = 0
	fs.lastActivityTick = nil
	fs.timedOut = false
	fs.responseFingerprint = ""
}

// fingerprint produces a deterministic identity fingerprint for a
// packet: the Blake2b-224 digest of its canonical wire bytes (which
// covers the content name hash, msgType, seqNum, and payload).
func (fs *FlowState) fingerprint(pkt *LevisPacket) (string, error) {
	wire, err := pkt.MarshalBinary()
	if err != nil {
		return "", err
	}
	sum := Blake2b224(wire)
	return hex.EncodeToString(sum[:]), nil
}

// bindActiveRequest records the active flow binding: sequence number,
// flow identity, content name hash, and request fingerprint.
func (fs *FlowState) bindActiveRequest(pkt *LevisPacket, flowID string) error {
	fp, err := fs.fingerprint(pkt)
	if err != nil {
		return err
	}
	seq := pkt.SeqNum
	fs.lastRequestSeq = &seq
	fs.activeFlowID = flowID
	fs.activeRequestName = pkt.NdnPayloadHash
	fs.activeRequestNameSet = true
	fs.activeRequestFingerprint = fp
	return nil
}

// requireActiveRequestName verifies the packet carries the same
// content name hash as the active request (rule 12).
func (fs *FlowState) requireActiveRequestName(pkt *LevisPacket) error {
	if !fs.activeRequestNameSet || pkt.NdnPayloadHash != fs.activeRequestName {
		return errors.New(flowKindName(pkt) + " does not match the active request content name")
	}
	return nil
}

// touch updates the activity clock for timeout tracking.
func (fs *FlowState) touch(tick *int) {
	if tick != nil {
		fs.lastActivityTick = tick
	}
}

// hasExceededTimeoutWindow implements the rule-8 predicate:
// tick - lastActivityTick > timeoutSteps on an active, incomplete
// flow.
func (fs *FlowState) hasExceededTimeoutWindow(tick *int) bool {
	return tick != nil &&
		fs.lastRequestSeq != nil &&
		!fs.completed &&
		fs.lastActivityTick != nil &&
		*tick-*fs.lastActivityTick > fs.timeoutSteps
}

// ensureNotTimedOut marks the flow as timed out and returns
// ErrFlowTimedOut when the timeout window is exceeded.
func (fs *FlowState) ensureNotTimedOut(tick *int) error {
	if fs.hasExceededTimeoutWindow(tick) {
		fs.timedOut = true
		return newFlowTimeoutError("Active flow exceeded timeout window")
	}
	return nil
}

// ---------------------------------------------------------------------
// per-type transitions
// ---------------------------------------------------------------------

// observeRequest handles rules 1, 4, 5, 6, 7, 18.
func (fs *FlowState) observeRequest(pkt *LevisPacket, flowID string, tick *int) error {
	if fs.lastRequestSeq != nil && !fs.completed {
		switch {
		case fs.timedOut:
			// Rule 18: a new request after the previous flow timed
			// out resets the state machine and falls through to bind
			// the new flow below.
			fs.resetActiveFlow()
		case pkt.SeqNum == *fs.lastRequestSeq && flowID == fs.activeFlowID:
			// Retransmission of the active request.
			fp, err := fs.fingerprint(pkt)
			if err != nil {
				return err
			}
			if fp != fs.activeRequestFingerprint {
				// Rule 5: duplicate request with a different binding.
				return errors.New("Retransmitted request does not match the original request binding")
			}
			if fs.responseSeen {
				// Rule 6: no retransmission after the response arrived.
				return errors.New("Cannot retransmit request after the response arrived")
			}
			if fs.retryCount >= fs.maxRetries {
				// Rule 7: retransmission budget exhausted.
				fs.timedOut = true
				return newFlowTimeoutError("Retransmission budget exhausted for active request")
			}
			// Rule 4: tolerate as a retry.
			fs.retryCount++
			fs.timedOut = false
			fs.touch(tick)
			return nil
		default:
			return errors.New("New request arrived before the prior flow completed")
		}
	}

	// Rule 1: first request binds the flow.
	if err := fs.bindActiveRequest(pkt, flowID); err != nil {
		return err
	}
	fs.responseSeen = false
	fs.completed = false
	fs.retryCount = 0
	fs.timedOut = false
	fs.responseFingerprint = ""
	fs.touch(tick)
	return nil
}

// observeResponse handles rules 2, 8, 10, 11, 12, 13, 14, 15, 16.
func (fs *FlowState) observeResponse(pkt *LevisPacket, flowID string, tick *int) error {
	if err := fs.ensureNotTimedOut(tick); err != nil {
		return err
	}
	if fs.lastRequestSeq == nil || pkt.SeqNum != *fs.lastRequestSeq {
		// Rule 10: wrong sequence.
		return errors.New("Response does not match an active request sequence")
	}
	if flowID != fs.activeFlowID {
		// Rule 11: wrong flow identity.
		return errors.New("Response does not match the active flow identity")
	}
	if err := fs.requireActiveRequestName(pkt); err != nil {
		// Rule 12: wrong content name hash.
		return err
	}
	fp, err := fs.fingerprint(pkt)
	if err != nil {
		return err
	}
	if fs.responseSeen {
		if fp != fs.responseFingerprint {
			// Rule 14: conflicting duplicate response — possible
			// poisoning.
			return errors.New("Conflicting duplicate response does not match the active payload")
		}
		// Rule 13: benign duplicate response is tolerated.
	} else {
		fs.responseFingerprint = fp
	}
	// Rule 2: matching response enters awaiting_ack.
	fs.responseSeen = true
	fs.touch(tick)
	return nil
}

// observeAck handles rules 3 and 9.
func (fs *FlowState) observeAck(pkt *LevisPacket, flowID string, tick *int) error {
	if err := fs.ensureNotTimedOut(tick); err != nil {
		return err
	}
	if fs.lastRequestSeq == nil || pkt.SeqNum != *fs.lastRequestSeq {
		return errors.New("Ack does not match the active request sequence")
	}
	if flowID != fs.activeFlowID {
		return errors.New("Ack does not match the active flow identity")
	}
	if err := fs.requireActiveRequestName(pkt); err != nil {
		return err
	}
	if !fs.responseSeen {
		// Rule 9: ack before response.
		return errors.New("Ack arrived before the active response")
	}
	// Rule 3: terminal ACK completes the flow.
	fs.rememberCompletedFlow()
	fs.completed = true
	fs.timedOut = false
	fs.touch(tick)
	return nil
}
