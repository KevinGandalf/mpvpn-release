package stack

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// With gVisor's default 60s TIME_WAIT, ~5% of host connects hung when a
// source port was reused (lab: 64 of 1243 in 40s; 0 of 68439 with the fix).
func TestIngressShortTimeWait(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer s.Close()
	if err := configureTCP(s); err != nil {
		t.Fatal(err)
	}
	var tw tcpip.TCPTimeWaitTimeoutOption
	if e := s.TransportProtocolOption(tcp.ProtocolNumber, &tw); e != nil {
		t.Fatal(e)
	}
	if time.Duration(tw) > time.Second {
		t.Fatalf("TIME_WAIT on the ingress stack is %s", time.Duration(tw))
	}
}
