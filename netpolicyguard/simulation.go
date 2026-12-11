package netpolicyguard

import (
	"fmt"
	"math/rand"
	"time"
)

type ScenarioOptions struct {
	Rounds              int
	Tick                time.Duration
	ObservationDuration time.Duration
	ObservationInterval time.Duration
	Seed                int64
}

func DefaultScenarioOptions() ScenarioOptions {
	return ScenarioOptions{
		Rounds:              TenScaleRounds,
		Tick:                5 * time.Millisecond,
		ObservationDuration: LegacyStaleWindow + 500*time.Millisecond,
		ObservationInterval: 50 * time.Millisecond,
		Seed:                82192,
	}
}

type RoundReport struct {
	Round            int
	ScaleOut         *ScaleOperation
	ScaleIn          *ScaleOperation
	Packets          int64
	ViolationsBefore int64
	ViolationsAfter  int64
	ScaleOutLatency  time.Duration
	ScaleInLatency   time.Duration
	GuardLatency     time.Duration
}

type Report struct {
	Options        ScenarioOptions
	Cluster        *Cluster
	Rounds         []RoundReport
	Violations     []Violation
	Convergence    []ConvergenceRecord
	MaxConvergence time.Duration
	TotalPackets   int64
}

func (r *Report) OK() bool {
	if r == nil || r.Cluster == nil {
		return false
	}
	if r.Options.Rounds <= 0 || len(r.Rounds) != r.Options.Rounds {
		return false
	}
	if len(r.Violations) != 0 {
		return false
	}
	if r.MaxConvergence > ConvergenceLimit {
		return false
	}
	for _, round := range r.Rounds {
		if round.ScaleOut == nil || round.ScaleIn == nil || !round.ScaleOut.Succeeded || !round.ScaleIn.Succeeded {
			return false
		}
		if round.ScaleOutLatency > ConvergenceLimit || round.ScaleInLatency > ConvergenceLimit {
			return false
		}
	}
	return true
}

func BaselinePolicy() PolicyDocument {
	return PolicyDocument{
		ID:            "tiered-web-api-db",
		Name:          "default-deny tier policy",
		DefaultAction: ActionDeny,
		Rules: []Rule{
			{
				ID:               "allow-web-to-api-8080",
				Name:             "web can call api",
				Action:           ActionAllow,
				Direction:        DirectionAny,
				Source:           PeerSelector{Labels: map[string]string{"tier": "web"}},
				Destination:      PeerSelector{Labels: map[string]string{"tier": "api"}},
				Protocol:         ProtocolTCP,
				DestinationPorts: []PortRange{{First: 8080, Last: 8080}},
				Priority:         100,
			},
			{
				ID:               "allow-api-to-db-5432",
				Name:             "api can call db",
				Action:           ActionAllow,
				Direction:        DirectionAny,
				Source:           PeerSelector{Labels: map[string]string{"tier": "api"}},
				Destination:      PeerSelector{Labels: map[string]string{"tier": "db"}},
				Protocol:         ProtocolTCP,
				DestinationPorts: []PortRange{{First: 5432, Last: 5432}},
				Priority:         100,
			},
		},
	}
}

func BaselineTopology() ([]NodeState, []Endpoint) {
	nodes := make([]NodeState, 0, 4)
	endpoints := make([]Endpoint, 0, 12)
	for i := 0; i < 4; i++ {
		nodeID := NodeID(fmt.Sprintf("node-%d", i))
		nodes = append(nodes, NodeState{ID: nodeID, IP: fmt.Sprintf("10.0.0.%d", 20+i), Online: true, Registered: 0})
		endpoints = append(endpoints,
			Endpoint{ID: EndpointID(fmt.Sprintf("web-node-%d", i)), Node: nodeID, IP: fmt.Sprintf("10.10.0.%d", 10+i), Labels: map[string]string{"tier": "web", "zone": "primary"}, Active: true},
			Endpoint{ID: EndpointID(fmt.Sprintf("api-node-%d", i)), Node: nodeID, IP: fmt.Sprintf("10.20.0.%d", 10+i), Labels: map[string]string{"tier": "api", "zone": "primary"}, Active: true},
			Endpoint{ID: EndpointID(fmt.Sprintf("db-node-%d", i)), Node: nodeID, IP: fmt.Sprintf("10.30.0.%d", 10+i), Labels: map[string]string{"tier": "db", "zone": "primary"}, Active: true},
		)
	}
	return nodes, endpoints
}

func ScaleOutTopology(round int) (NodeState, []Endpoint) {
	nodeID := NodeID(fmt.Sprintf("node-scale-%d", round))
	node := NodeState{ID: nodeID, IP: fmt.Sprintf("10.99.%d.1", round), Online: true, Registered: time.Duration(round) * time.Second}
	endpoints := []Endpoint{
		{ID: EndpointID(fmt.Sprintf("web-scale-%d", round)), Node: nodeID, IP: fmt.Sprintf("10.10.%d.10", round+1), Labels: map[string]string{"tier": "web", "zone": "scale"}, Active: true},
		{ID: EndpointID(fmt.Sprintf("api-scale-%d", round)), Node: nodeID, IP: fmt.Sprintf("10.20.%d.10", round+1), Labels: map[string]string{"tier": "api", "zone": "scale"}, Active: true},
		{ID: EndpointID(fmt.Sprintf("db-scale-%d", round)), Node: nodeID, IP: fmt.Sprintf("10.30.%d.10", round+1), Labels: map[string]string{"tier": "db", "zone": "scale"}, Active: true},
	}
	return node, endpoints
}

type TrafficGenerator struct {
	rng *rand.Rand
}

func NewTrafficGenerator(seed int64) *TrafficGenerator {
	return &TrafficGenerator{rng: rand.New(rand.NewSource(seed))}
}

func (g *TrafficGenerator) GenerateTierTraffic(c *Cluster, round int) int {
	endpoints := c.Store().Endpoints()
	return g.GenerateTrafficAmong(c, round, endpoints)
}

func (g *TrafficGenerator) GenerateTrafficAmong(c *Cluster, round int, endpoints []Endpoint) int {
	byTier := make(map[string][]Endpoint)
	for _, endpoint := range endpoints {
		if tier := endpoint.Labels["tier"]; tier != "" {
			byTier[tier] = append(byTier[tier], endpoint)
		}
	}
	sent := 0
	sent += g.probeFlow(c, round, byTier["web"], byTier["api"], ProtocolTCP, 8080)
	sent += g.probeFlow(c, round, byTier["api"], byTier["db"], ProtocolTCP, 5432)
	sent += g.probeFlow(c, round, byTier["web"], byTier["db"], ProtocolTCP, 5432)
	sent += g.probeFlow(c, round, byTier["web"], byTier["api"], ProtocolUDP, 8080)
	return sent
}

func (g *TrafficGenerator) ProbeRetirement(c *Cluster, round int, targets []Endpoint) int {
	peers := c.Store().Endpoints()
	sent := 0
	for _, target := range targets {
		peer := g.pickPeer(target.IP, peers)
		if peer == nil {
			continue
		}
		c.Probe(Packet{
			SourceIP: target.IP, DestinationIP: peer.IP, Protocol: ProtocolTCP,
			SourcePort: uint16(40000 + g.rng.Intn(1000)), DestinationPort: 8080,
		}, round)
		sent++
		c.Probe(Packet{
			SourceIP: peer.IP, DestinationIP: target.IP, Protocol: ProtocolTCP,
			SourcePort: uint16(40000 + g.rng.Intn(1000)), DestinationPort: 8080,
		}, round)
		sent++
		c.Probe(Packet{
			SourceIP: target.IP, DestinationIP: peer.IP, Protocol: ProtocolUDP,
			SourcePort: uint16(40000 + g.rng.Intn(1000)), DestinationPort: 53,
		}, round)
		sent++
	}
	return sent
}

func (g *TrafficGenerator) probeFlow(c *Cluster, round int, sources []Endpoint, destinations []Endpoint, protocol Protocol, port uint16) int {
	if len(sources) == 0 || len(destinations) == 0 {
		return 0
	}
	source := sources[g.rng.Intn(len(sources))]
	destination := destinations[g.rng.Intn(len(destinations))]
	c.Probe(Packet{
		SourceIP: source.IP, DestinationIP: destination.IP, Protocol: protocol,
		SourcePort: uint16(30000 + g.rng.Intn(20000)), DestinationPort: port,
	}, round)
	return 1
}

func (g *TrafficGenerator) pickPeer(targetIP string, endpoints []Endpoint) *Endpoint {
	var candidates []Endpoint
	for _, endpoint := range endpoints {
		if endpoint.IP != targetIP {
			candidates = append(candidates, endpoint)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	peer := candidates[g.rng.Intn(len(candidates))]
	return &peer
}

func RunTenRounds(config Config, options ScenarioOptions) (*Report, error) {
	config = config.withDefaults()
	if options.Rounds <= 0 {
		options = DefaultScenarioOptions()
	}
	if options.Tick <= 0 {
		options.Tick = 5 * time.Millisecond
	}
	if options.ObservationDuration <= 0 {
		options.ObservationDuration = config.ObservationWindow
	}
	if options.ObservationInterval <= 0 {
		options.ObservationInterval = 50 * time.Millisecond
	}

	policy := BaselinePolicy()
	nodes, baselineEndpoints := BaselineTopology()
	cluster := NewCluster(config, policy, nodes, baselineEndpoints)
	traffic := NewTrafficGenerator(options.Seed)
	activeNodes := []NodeID{"node-0", "node-1", "node-2", "node-3"}
	report := &Report{Options: options, Cluster: cluster}

	for round := 0; round < options.Rounds; round++ {
		roundReport := RoundReport{Round: round}
		outNode, outEndpoints := ScaleOutTopology(round)
		outOperation, err := cluster.StartScaleOutNode(round, outNode, outEndpoints)
		if err != nil {
			return report, err
		}
		roundReport.ViolationsBefore = cluster.MetricsSnapshot().Violations
		driveWithTraffic(cluster, outOperation, options.Tick, func() int {
			return traffic.GenerateTrafficAmong(cluster, round, baselineEndpoints)
		})
		if !outOperation.Succeeded {
			return report, fmt.Errorf("round %d scale-out did not converge: %s", round, outOperation.Failure)
		}
		roundReport.ScaleOut = outOperation
		roundReport.ScaleOutLatency = outOperation.Latency
		roundReport.Packets = cluster.MetricsSnapshot().PacketsProbed

		activeNodes = append(activeNodes, outNode.ID)
		victimID := activeNodes[0]
		activeNodes = activeNodes[1:]
		targets := cluster.Store().EndpointsOnNode(victimID)

		inOperation, err := cluster.StartScaleInNode(round, victimID)
		if err != nil {
			return report, err
		}
		driveWithTraffic(cluster, inOperation, options.Tick, func() int {
			return traffic.GenerateTierTraffic(cluster, round) + traffic.ProbeRetirement(cluster, round, targets)
		})
		if !inOperation.Succeeded {
			return report, fmt.Errorf("round %d scale-in did not converge: %s", round, inOperation.Failure)
		}
		roundReport.ScaleIn = inOperation
		roundReport.ScaleInLatency = inOperation.Latency
		roundReport.GuardLatency = inOperation.GuardLatency

		for elapsed := time.Duration(0); elapsed < options.ObservationDuration; elapsed += options.ObservationInterval {
			cluster.Advance(options.ObservationInterval)
			traffic.GenerateTierTraffic(cluster, round)
			traffic.ProbeRetirement(cluster, round, targets)
		}
		roundReport.ViolationsAfter = cluster.MetricsSnapshot().Violations
		report.Rounds = append(report.Rounds, roundReport)
	}

	report.Violations = cluster.Violations()
	report.Convergence = cluster.ConvergenceRecords()
	metrics := cluster.MetricsSnapshot()
	report.TotalPackets = metrics.PacketsProbed
	report.MaxConvergence = metrics.MaxConvergence
	return report, nil
}

func driveWithTraffic(cluster *Cluster, operation *ScaleOperation, tick time.Duration, traffic func() int) {
	deadline := operation.Deadline + 2*time.Second
	for !operation.Done && cluster.Now() < deadline {
		cluster.Advance(tick)
		if traffic != nil {
			traffic()
		}
	}
}

type OfflineReport struct {
	Cluster        *Cluster
	Operation      *ScaleOperation
	BeforeGen      Generation
	AfterReconnect Generation
	Violations     []Violation
}

func RunOfflineReconcileScenario(config Config) (*OfflineReport, error) {
	config = config.withDefaults()
	policy := BaselinePolicy()
	nodes := []NodeState{
		{ID: "node-online", IP: "10.0.0.1", Online: true},
		{ID: "node-offline", IP: "10.0.0.2", Online: true},
	}
	endpoints := []Endpoint{
		{ID: "web-online", Node: "node-online", IP: "10.10.0.1", Labels: map[string]string{"tier": "web"}, Active: true},
		{ID: "api-online", Node: "node-online", IP: "10.20.0.1", Labels: map[string]string{"tier": "api"}, Active: true},
		{ID: "web-offline", Node: "node-offline", IP: "10.10.0.2", Labels: map[string]string{"tier": "web"}, Active: true},
		{ID: "api-offline", Node: "node-offline", IP: "10.20.0.2", Labels: map[string]string{"tier": "api"}, Active: true},
	}
	cluster := NewCluster(config, policy, nodes, endpoints)
	cluster.SetNodeOffline("node-offline")
	beforeGen := cluster.NodeGeneration("node-offline")

	targets := cluster.Store().EndpointsOnNode("node-offline")
	operation, err := cluster.StartScaleInNode(0, "node-offline")
	if err != nil {
		return nil, err
	}
	traffic := NewTrafficGenerator(4242)
	driveWithTraffic(cluster, operation, 5*time.Millisecond, func() int {
		return traffic.GenerateTierTraffic(cluster, 0) + traffic.ProbeRetirement(cluster, 0, targets)
	})
	if !operation.Succeeded {
		return nil, fmt.Errorf("offline scale-in failed: %s", operation.Failure)
	}

	for i := 0; i < 40; i++ {
		cluster.Advance(50 * time.Millisecond)
		traffic.ProbeRetirement(cluster, 0, targets)
	}

	cluster.ReconnectNode("node-offline")
	for i := 0; i < 40; i++ {
		cluster.Advance(25 * time.Millisecond)
	}

	return &OfflineReport{
		Cluster:        cluster,
		Operation:      operation,
		BeforeGen:      beforeGen,
		AfterReconnect: cluster.NodeGeneration("node-offline"),
		Violations:     cluster.Violations(),
	}, nil
}
