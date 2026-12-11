package netpolicyguard

import "testing"

func TestOfflineNodeCatchUpAfterReconnect(t *testing.T) {
	report, err := RunOfflineReconcileScenario(DefaultConfig())
	if err != nil {
		t.Fatalf("offline scenario failed: %v", err)
	}
	if len(report.Violations) != 0 {
		t.Fatalf("offline scale-in produced %d violations: %+v", len(report.Violations), report.Violations)
	}
	if !report.Operation.Succeeded || report.Operation.Latency > ConvergenceLimit {
		t.Fatalf("offline operation succeeded=%v latency=%s", report.Operation.Succeeded, report.Operation.Latency)
	}
	if report.BeforeGen != 1 {
		t.Fatalf("offline agent initial generation = %d, want 1", report.BeforeGen)
	}
	if report.AfterReconnect != report.Cluster.Store().Generation() {
		t.Fatalf("reconnected generation = %d, committed generation = %d",
			report.AfterReconnect, report.Cluster.Store().Generation())
	}
	if missed := report.Cluster.MissedSnapshotCount("node-offline"); missed != 0 {
		t.Fatalf("missed snapshots still queued: %d", missed)
	}

	packet := testPacket("10.10.0.2", "10.20.0.1", 8080)
	record := report.Cluster.Probe(packet, 0)
	if record.Violation {
		t.Fatalf("post-reconnect probe was a violation: %+v", record)
	}
	if record.Decision.Allow {
		t.Fatalf("offline retiring endpoint still allowed after catch-up: %+v", record.Decision)
	}
	agentGeneration := report.Cluster.NodeGeneration("node-offline")
	if agentGeneration != report.Cluster.Store().Generation() {
		t.Fatalf("agent generation %d did not catch committed %d", agentGeneration, report.Cluster.Store().Generation())
	}
}
