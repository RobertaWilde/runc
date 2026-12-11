package netpolicyguard

import (
	"testing"
	"time"
)

func TestLegacyStalePropagationReproducesFifteenSecondLeak(t *testing.T) {
	policy := BaselinePolicy()
	target := Endpoint{
		ID: "web-retiring", Node: "legacy-node", IP: "192.0.2.10",
		Labels: map[string]string{"tier": "web"}, Active: true,
	}
	api := Endpoint{
		ID: "api-0", Node: "legacy-node-2", IP: "192.0.2.20",
		Labels: map[string]string{"tier": "api"}, Active: true,
	}
	initialEndpoints := map[EndpointID]Endpoint{target.ID: target, api.ID: api}
	initialACL := CompileACL(1, policy, initialEndpoints, nil, nil, 0)
	enforcer := NewEnforcer("legacy-agent", initialACL)

	remainingEndpoints := map[EndpointID]Endpoint{api.ID: api}
	desiredACL := CompileACL(2, policy, remainingEndpoints, nil, nil, 0)

	const step = 10 * time.Millisecond
	var leakTimes []time.Duration
	updated := false
	for elapsed := time.Duration(0); elapsed <= 20*time.Second; elapsed += step {
		if elapsed >= LegacyStaleWindow && !updated {
			enforcer.Apply(desiredACL)
			updated = true
		}
		packet := Packet{
			SourceIP: target.IP, DestinationIP: api.IP, Protocol: ProtocolTCP,
			SourcePort: 41000, DestinationPort: 8080, At: elapsed,
		}
		actual := enforcer.Decide(packet)
		expected := desiredACL.Decide(packet)
		if actual.Allow && !expected.Allow {
			leakTimes = append(leakTimes, elapsed)
		}
	}

	if len(leakTimes) == 0 {
		t.Fatal("legacy model did not reproduce stale allow")
	}
	if leakTimes[0] != 0 {
		t.Fatalf("first leak at %s, want 0", leakTimes[0])
	}
	last := leakTimes[len(leakTimes)-1]
	if last < LegacyStaleWindow-step {
		t.Fatalf("leak ended at %s, expected near %s", last, LegacyStaleWindow)
	}
	minimumLeaks := int(LegacyStaleWindow/step) - 5
	if len(leakTimes) < minimumLeaks {
		t.Fatalf("only %d leaking probes, want at least %d", len(leakTimes), minimumLeaks)
	}
	t.Logf("legacy stale allow reproduced for %d probes from %s to %s", len(leakTimes), leakTimes[0], last)

	postUpdate := enforcer.Decide(testPacket(target.IP, api.IP, 8080))
	if postUpdate.Allow {
		t.Fatal("legacy enforcer should deny after the delayed 15s update")
	}
}
