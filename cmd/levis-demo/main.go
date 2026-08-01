// Command levis-demo demonstrates a minimal Levis request/response/
// acknowledgment exchange through the FlowState state machine,
// printing the canonical wire bytes of each packet.
package main

import (
	"encoding/hex"
	"fmt"
	"os"

	"github.com/jayluxferro/levis/v2"
)

func main() {
	name := "ndn/local/sensor"
	flowID := v2.FixtureFlowID(1, "")

	flow := v2.NewFlowState(v2.FlowStateConfig{})
	packets := []*v2.LevisPacket{
		v2.BuildDiscovery(name, 0),
		v2.BuildRequest(name, 1, "telemetry/latest", flowID),
		v2.BuildResponse(name, 1, "temperature=24.1", flowID),
		v2.BuildAck(name, 1, flowID),
	}

	for i, pkt := range packets {
		if err := flow.Observe(pkt, nil); err != nil {
			fmt.Fprintf(os.Stderr, "observe %d (%s): %v\n", i, pkt.MsgType, err)
			os.Exit(1)
		}
		wire, err := pkt.MarshalBinary()
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal %d: %v\n", i, err)
			os.Exit(1)
		}
		fmt.Printf("%-18s %s\n", pkt.MsgType, hex.EncodeToString(wire))
	}

	fmt.Printf("flow_status=%s flow_completed=%t\n", flow.Status(), flow.Completed())
	if !flow.Completed() {
		os.Exit(1)
	}
}
