package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"netpolicyguard"
)

func main() {
	rounds := flag.Int("rounds", netpolicyguard.TenScaleRounds, "number of scale-out/scale-in rounds")
	offline := flag.Bool("offline", false, "run the offline-node reconciliation scenario")
	verbose := flag.Bool("verbose", true, "print per-round convergence details")
	flag.Parse()

	if *offline {
		runOffline()
		return
	}
	runTenRounds(*rounds, *verbose)
}

func runTenRounds(rounds int, verbose bool) {
	options := netpolicyguard.DefaultScenarioOptions()
	options.Rounds = rounds
	report, err := netpolicyguard.RunTenRounds(netpolicyguard.DefaultConfig(), options)
	if err != nil {
		fmt.Printf("SCALE_CHECK_FAILED: %v\n", err)
		os.Exit(1)
	}

	metrics := report.Cluster.MetricsSnapshot()
	fmt.Printf("rounds=%d packets=%d allowed=%d denied=%d violations=%d rollouts=%d acks=%d max_convergence=%s limit=%s\n",
		len(report.Rounds), report.TotalPackets, metrics.PacketsAllowed, metrics.PacketsDenied,
		len(report.Violations), metrics.Rollouts, metrics.BarrierACKs,
		report.MaxConvergence.Round(time.Millisecond), netpolicyguard.ConvergenceLimit)
	if verbose {
		for _, round := range report.Rounds {
			fmt.Printf("round=%02d scale_out=%s guard=%s scale_in=%s targets=%d\n",
				round.Round,
				round.ScaleOutLatency.Round(time.Microsecond),
				round.GuardLatency.Round(time.Microsecond),
				round.ScaleInLatency.Round(time.Microsecond),
				len(round.ScaleIn.Targets))
		}
	}

	if rounds != netpolicyguard.TenScaleRounds {
		fmt.Printf("NOTE: requested %d rounds; acceptance gate defaults to %d rounds\n", rounds, netpolicyguard.TenScaleRounds)
	}
	if !report.OK() || rounds != netpolicyguard.TenScaleRounds || len(report.Violations) != 0 || report.MaxConvergence > netpolicyguard.ConvergenceLimit {
		fmt.Println("SCALE_CHECK_FAILED")
		os.Exit(1)
	}
	fmt.Println("SCALE_CHECK_OK")
}

func runOffline() {
	report, err := netpolicyguard.RunOfflineReconcileScenario(netpolicyguard.DefaultConfig())
	if err != nil {
		fmt.Printf("OFFLINE_CATCHUP_FAILED: %v\n", err)
		os.Exit(1)
	}
	committedGeneration := report.Cluster.Store().Generation()
	ok := len(report.Violations) == 0 &&
		report.Operation.Succeeded &&
		report.Operation.Latency <= netpolicyguard.ConvergenceLimit &&
		report.AfterReconnect == committedGeneration &&
		report.Cluster.MissedSnapshotCount("node-offline") == 0
	fmt.Printf("offline_before_gen=%d reconnect_gen=%d committed_gen=%d violations=%d convergence=%s\n",
		report.BeforeGen, report.AfterReconnect, committedGeneration, len(report.Violations),
		report.Operation.Latency.Round(time.Millisecond))
	if !ok {
		fmt.Println("OFFLINE_CATCHUP_FAILED")
		os.Exit(1)
	}
	fmt.Println("OFFLINE_CATCHUP_OK")
}
