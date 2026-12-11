package netpolicyguard

import (
	"testing"
	"time"
)

func TestTenScaleRoundsNoUnauthorizedAllow(t *testing.T) {
	options := DefaultScenarioOptions()
	options.ObservationInterval = 25 * time.Millisecond
	report, err := RunTenRounds(DefaultConfig(), options)
	if err != nil {
		t.Fatalf("ten-round scenario failed: %v", err)
	}
	if report.Options.Rounds != TenScaleRounds || len(report.Rounds) != TenScaleRounds {
		t.Fatalf("rounds = %d/%d, want 10", report.Options.Rounds, len(report.Rounds))
	}
	if len(report.Violations) != 0 {
		for _, violation := range report.Violations {
			t.Errorf("unauthorized allow at %s round %d packet %s %s -> %s enforcer=%s rule=%s gen=%d/%d",
				violation.At, violation.Round, violation.PacketID, violation.SourceIP, violation.DestIP,
				violation.Enforcer, violation.RuleID, violation.ActualGen, violation.ExpectedGen)
		}
	}
	if report.MaxConvergence > ConvergenceLimit {
		t.Fatalf("max convergence %s exceeds limit %s", report.MaxConvergence, ConvergenceLimit)
	}
	if report.TotalPackets < 30000 {
		t.Fatalf("only %d probes, want broad traffic coverage", report.TotalPackets)
	}
	for _, round := range report.Rounds {
		if round.ScaleOutLatency > ConvergenceLimit || round.ScaleInLatency > ConvergenceLimit {
			t.Fatalf("round %d latency out=%s in=%s", round.Round, round.ScaleOutLatency, round.ScaleInLatency)
		}
		if round.GuardLatency <= 0 || round.GuardLatency >= ConvergenceLimit {
			t.Fatalf("round %d guard latency invalid: %s", round.Round, round.GuardLatency)
		}
		t.Logf("round %02d: out=%s in=%s guard=%s packets_total=%d violations=%d",
			round.Round, round.ScaleOutLatency.Round(time.Millisecond), round.ScaleInLatency.Round(time.Millisecond),
			round.GuardLatency.Round(time.Millisecond), report.TotalPackets, round.ViolationsAfter)
	}
	metrics := report.Cluster.MetricsSnapshot()
	t.Logf("packets=%d allowed=%d denied=%d rollouts=%d acks=%d max_convergence=%s",
		metrics.PacketsProbed, metrics.PacketsAllowed, metrics.PacketsDenied,
		metrics.Rollouts, metrics.BarrierACKs, metrics.MaxConvergence.Round(time.Millisecond))
}

func TestTenRoundDefaultObservationWindowIsFastAndSafe(t *testing.T) {
	report, err := RunTenRounds(DefaultConfig(), DefaultScenarioOptions())
	if err != nil {
		t.Fatalf("default ten-round scenario failed: %v", err)
	}
	if !report.OK() {
		t.Fatalf("report not OK: violations=%d max=%s rounds=%d",
			len(report.Violations), report.MaxConvergence, len(report.Rounds))
	}
}
