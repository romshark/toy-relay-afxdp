package acceptance

import (
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/romshark/toy-relay-afxdp/internal/impls"
	"github.com/romshark/toy-relay-afxdp/wire"
)

// TestFragmentsAreDropped tests that socket and frame relays reject datagrams
// that exceed [wire.MaxPacket], whether reassembled or received as fragments.
func TestFragmentsAreDropped(t *testing.T) {
	for _, env := range Envs(t) {
		for _, impl := range impls.All {
			if !impl.Envs.Has(env.Kind()) {
				continue
			}
			t.Run(impl.Name+"/"+env.Name(), func(t *testing.T) {
				runFragmentTest(t, env, impl)
			})
		}
	}
}

func runFragmentTest(t *testing.T, env Env, impl impls.Impl) {
	bin := binaryFor(t, impl)
	params := env.Params(t)

	sink := env.Sink(t, env.SinkAddr())
	port := uint16(sink.LocalAddr().(*net.UDPAddr).Port)
	sinkIP := net.IP(env.SinkAddr().AsSlice())

	relay := env.Start(t, bin, impl.Args(params))
	sender := env.Sender(t, params.ListenAddr)
	defer func() {
		if t.Failed() {
			t.Logf("%s output:\n%s", impl.Name, relay.Output())
		}
	}()
	waitReady(t, relay, sender, sink, sinkIP, port)

	// Linux sets DF on UDP sockets and does path-MTU discovery,
	// so an oversized send fails with EMSGSIZE instead of fragmenting.
	// Turn it off so the test puts real fragments on the wire.
	if err := setPMTUDiscOff(sender); err != nil {
		t.Fatalf("disable path-MTU discovery: %v", err)
	}

	// Well past any MTU on either environment, so it fragments on the rig;
	// on loopback (MTU 65536) it arrives whole and the size rule alone
	// must reject it. Both are failures of the same contract.
	for _, size := range []int{wire.MaxPacket + 1, 3000, 8000} {
		payload := make([]byte, size-wire.HeaderLen)
		for i := range payload {
			payload[i] = byte('a' + i%26)
		}
		pkt := packet(t, sinkIP, port, string(payload))

		if _, err := sender.Write(pkt); err != nil {
			// EMSGSIZE means the sender's kernel refused to fragment,
			// which is itself a guarantee the packet never reached the relay.
			if errors.Is(err, syscall.EMSGSIZE) {
				t.Logf("%d bytes: sender refused with EMSGSIZE, nothing on the wire",
					size)
				continue
			}
			t.Fatalf("%d bytes: send: %v", size, err)
		}
		t.Logf("%d bytes: sent", size)
	}

	// A valid tail packet proves hostile input did not stop the relay.
	const tail = "still-forwarding"
	if _, err := sender.Write(packet(t, sinkIP, port, tail)); err != nil {
		if stopped, how := relay.Exited(); stopped {
			t.Fatalf("%s stopped (%s) on the oversized packets:\n%s",
				impl.Name, how, relay.Output())
		}
		t.Fatalf("send the valid packet that follows the oversized ones: %v", err)
	}

	var oversized []string
	forwarded := false
	for _, g := range drain(t, sink) {
		if g == tail {
			forwarded = true
			continue
		}
		oversized = append(oversized, g)
	}
	if len(oversized) != 0 {
		t.Errorf("%d oversized packets were forwarded, want none (first is %d bytes)",
			len(oversized), len(oversized[0]))
	}
	if !forwarded {
		t.Errorf("the valid packet sent after the oversized ones never arrived; "+
			"%s stopped forwarding on input it had to drop", impl.Name)
	}
}

// setPMTUDiscOff clears IP_MTU_DISCOVER so the kernel fragments oversized
// datagrams rather than rejecting them.
func setPMTUDiscOff(c *net.UDPConn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP,
			syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_DONT)
	}); err != nil {
		return err
	}
	return serr
}
