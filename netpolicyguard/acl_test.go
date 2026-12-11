package netpolicyguard

import (
	"testing"
)

func testPacket(sourceIP, destinationIP string, port uint16) Packet {
	return Packet{
		SourceIP:        sourceIP,
		DestinationIP:   destinationIP,
		Protocol:        ProtocolTCP,
		SourcePort:      41000,
		DestinationPort: port,
	}
}

func TestCompileDefaultDenyAndLabelAllow(t *testing.T) {
	policy := BaselinePolicy()
	nodes, endpoints := BaselineTopology()
	_ = nodes
	acl := CompileACL(1, policy, endpointMap(endpoints), nil, nil, 0)

	allowed := acl.Decide(testPacket("10.10.0.10", "10.20.0.10", 8080))
	if !allowed.Allow || allowed.RuleID != "allow-web-to-api-8080" {
		t.Fatalf("expected web-to-api allow, got %+v", allowed)
	}

	wrongPort := acl.Decide(testPacket("10.10.0.10", "10.20.0.10", 8081))
	if wrongPort.Allow {
		t.Fatalf("port outside policy was allowed: %+v", wrongPort)
	}

	webToDB := acl.Decide(testPacket("10.10.0.10", "10.30.0.10", 5432))
	if webToDB.Allow || webToDB.RuleID != "default" {
		t.Fatalf("web-to-db should hit default deny, got %+v", webToDB)
	}

	unknown := acl.Decide(testPacket("198.51.100.1", "198.51.100.2", 80))
	if unknown.Allow {
		t.Fatalf("unknown peers must fail closed, got %+v", unknown)
	}
}

func TestGuardDeniesRetiringEndpointBeforeFinalMembershipRemoval(t *testing.T) {
	policy := BaselinePolicy()
	endpoints := map[EndpointID]Endpoint{
		"web-retiring": {
			ID: "web-retiring", Node: "node-0", IP: "10.10.0.99",
			Labels: map[string]string{"tier": "web"}, Active: true,
		},
		"api-0": {
			ID: "api-0", Node: "node-1", IP: "10.20.0.10",
			Labels: map[string]string{"tier": "api"}, Active: true,
		},
	}
	oldACL := CompileACL(1, policy, endpoints, nil, nil, 0)
	oldDecision := oldACL.Decide(testPacket("10.10.0.99", "10.20.0.10", 8080))
	if !oldDecision.Allow {
		t.Fatalf("baseline policy should allow retiring web before fence, got %+v", oldDecision)
	}

	guards := []GuardTarget{{EndpointID: "web-retiring", Node: "node-0", IP: "10.10.0.99", Reason: "scale-in"}}
	guardACL := CompileACL(2, policy, endpoints, nil, guards, 1)
	for _, packet := range []Packet{
		testPacket("10.10.0.99", "10.20.0.10", 8080),
		testPacket("10.20.0.10", "10.10.0.99", 8080),
		{SourceIP: "10.10.0.99", DestinationIP: "10.20.0.10", Protocol: ProtocolUDP, DestinationPort: 53},
	} {
		decision := guardACL.Decide(packet)
		if decision.Allow {
			t.Fatalf("retiring endpoint packet was allowed by guard: %+v packet=%+v", decision, packet)
		}
		if decision.RuleID == "default" {
			t.Fatalf("guard should match explicit deny before default: %+v", decision)
		}
	}
}

func TestTombstoneRemainsDenyAfterIPReuse(t *testing.T) {
	policy := BaselinePolicy()
	tombstones := map[EndpointID]Tombstone{
		"old-web": {EndpointID: "old-web", Node: "node-0", IP: "10.10.0.99"},
	}
	acl := CompileACL(3, policy, map[EndpointID]Endpoint{}, tombstones, nil, 2)
	decision := acl.Decide(testPacket("10.10.0.99", "10.20.0.10", 8080))
	if decision.Allow {
		t.Fatalf("tombstoned IP must remain denied: %+v", decision)
	}
}

func TestACLChecksumStableAndGenerationOrdered(t *testing.T) {
	policy := BaselinePolicy()
	_, endpoints := BaselineTopology()
	first := CompileACL(1, policy, endpointMap(endpoints), nil, nil, 0)
	second := CompileACL(1, policy, endpointMap(endpoints), nil, nil, 0)
	if first.Checksum != second.Checksum {
		t.Fatalf("same ACL compiled different checksums: %d != %d", first.Checksum, second.Checksum)
	}
	enforcer := NewEnforcer("test", first)
	if enforcer.Apply(second) {
		t.Fatal("same generation snapshot must be rejected as non-monotonic")
	}
	later := CompileACL(2, policy, endpointMap(endpoints), nil, nil, 1)
	if !enforcer.Apply(later) {
		t.Fatal("higher generation should apply")
	}
	stale := CompileACL(1, policy, endpointMap(endpoints), nil, nil, 0)
	if enforcer.Apply(stale) {
		t.Fatal("stale generation must never overwrite newer ACL")
	}
	if enforcer.Generation() != 2 {
		t.Fatalf("generation = %d, want 2", enforcer.Generation())
	}
}

func endpointMap(endpoints []Endpoint) map[EndpointID]Endpoint {
	result := make(map[EndpointID]Endpoint, len(endpoints))
	for _, endpoint := range endpoints {
		result[endpoint.ID] = endpoint
	}
	return result
}
