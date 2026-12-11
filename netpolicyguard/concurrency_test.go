package netpolicyguard

import (
	"fmt"
	"sync"
	"testing"
)

func TestConcurrentStoreUpdatesAndEnforcerApply(t *testing.T) {
	store := NewStore(BaselinePolicy(), nil, nil)
	enforcer := NewEnforcer("race-enforcer", store.CurrentACL())
	const writers = 64
	var wg sync.WaitGroup
	for writer := 0; writer < writers; writer++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			rule := Rule{
				ID:               RuleID(fmt.Sprintf("concurrent-rule-%d", index)),
				Action:           ActionAllow,
				Protocol:         ProtocolTCP,
				Source:           PeerSelector{All: true},
				Destination:      PeerSelector{All: true},
				DestinationPorts: []PortRange{{First: uint16(2000 + index), Last: uint16(2000 + index)}},
				Priority:         index,
			}
			store.AddRule(rule)
			generation := store.AllocateGeneration()
			acl := store.CompileCurrent(generation, nil, 0)
			enforcer.Apply(acl)
		}(writer)
	}
	wg.Wait()

	policy := store.Policy()
	if len(policy.Rules) != len(BaselinePolicy().Rules)+writers {
		t.Fatalf("rules = %d, want %d", len(policy.Rules), len(BaselinePolicy().Rules)+writers)
	}
	finalGeneration := store.AllocateGeneration()
	finalACL := store.CompileCurrent(finalGeneration, nil, 0)
	if !enforcer.Apply(finalACL) {
		t.Fatal("final ordered snapshot was not applied")
	}
	if enforcer.Generation() != finalGeneration {
		t.Fatalf("enforcer generation = %d, want %d", enforcer.Generation(), finalGeneration)
	}

	var probeWG sync.WaitGroup
	packet := testPacket("10.10.0.1", "10.20.0.1", 2000)
	for reader := 0; reader < 32; reader++ {
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			for i := 0; i < 200; i++ {
				_ = enforcer.Decide(packet)
			}
		}()
	}
	probeWG.Wait()
}

func TestConcurrentClusterPolicyRollouts(t *testing.T) {
	cfg := DefaultConfig()
	nodes, endpoints := BaselineTopology()
	cluster := NewCluster(cfg, BaselinePolicy(), nodes, endpoints)
	const writers = 32
	var wg sync.WaitGroup
	for writer := 0; writer < writers; writer++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			policy := BaselinePolicy()
			policy.ID = PolicyID(fmt.Sprintf("concurrent-policy-%d", index))
			policy.Rules = append(policy.Rules, Rule{
				ID:               RuleID(fmt.Sprintf("extra-%d", index)),
				Action:           ActionAllow,
				Protocol:         ProtocolTCP,
				Source:           PeerSelector{All: true},
				Destination:      PeerSelector{All: true},
				DestinationPorts: []PortRange{{First: uint16(3000 + index), Last: uint16(3000 + index)}},
				Priority:         200 + index,
			})
			cluster.ApplyPolicySynchronously(policy)
		}(writer)
	}
	wg.Wait()
	if cluster.MetricsSnapshot().Rollouts != 0 {
		t.Fatal("synchronous updates should not create virtual rollout barriers")
	}
	if cluster.FabricGeneration() == 0 {
		t.Fatal("fabric enforcer missing generation")
	}
}
