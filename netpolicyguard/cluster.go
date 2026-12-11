package netpolicyguard

import (
	"fmt"
	"math/rand"
	"sort"
	"sync"
	"time"
)

type Config struct {
	Limit             time.Duration
	BaseDelivery      time.Duration
	DeliveryJitter    time.Duration
	ApplyDelay        time.Duration
	AckDelay          time.Duration
	ReconnectDelay    time.Duration
	ObservationWindow time.Duration
	Seed              int64
}

func DefaultConfig() Config {
	return Config{
		Limit:             ConvergenceLimit,
		BaseDelivery:      45 * time.Millisecond,
		DeliveryJitter:    35 * time.Millisecond,
		ApplyDelay:        2 * time.Millisecond,
		AckDelay:          8 * time.Millisecond,
		ReconnectDelay:    120 * time.Millisecond,
		ObservationWindow: LegacyStaleWindow + 500*time.Millisecond,
		Seed:              82192,
	}
}

func (c Config) withDefaults() Config {
	defaults := DefaultConfig()
	if c.Limit <= 0 {
		c.Limit = defaults.Limit
	}
	if c.BaseDelivery <= 0 {
		c.BaseDelivery = defaults.BaseDelivery
	}
	if c.DeliveryJitter < 0 {
		c.DeliveryJitter = defaults.DeliveryJitter
	}
	if c.ApplyDelay <= 0 {
		c.ApplyDelay = defaults.ApplyDelay
	}
	if c.AckDelay <= 0 {
		c.AckDelay = defaults.AckDelay
	}
	if c.ReconnectDelay <= 0 {
		c.ReconnectDelay = defaults.ReconnectDelay
	}
	if c.ObservationWindow <= 0 {
		c.ObservationWindow = defaults.ObservationWindow
	}
	if c.Seed == 0 {
		c.Seed = defaults.Seed
	}
	return c
}

type OperationPhase string

const (
	PhaseGuard   OperationPhase = "guard-barrier"
	PhaseFinal   OperationPhase = "final-barrier"
	PhaseRollout OperationPhase = "rollout-barrier"
	PhaseDone    OperationPhase = "done"
	PhaseFailed  OperationPhase = "failed"
)

type ScaleOperation struct {
	ID           OperationID
	Round        int
	Kind         string
	Node         NodeID
	StartedAt    time.Duration
	Deadline     time.Duration
	Phase        OperationPhase
	Targets      []EndpointID
	GuardGen     Generation
	FinalGen     Generation
	GuardACL     *ACL
	FinalACL     *ACL
	Barriers     map[Generation]*Barrier
	Done         bool
	Succeeded    bool
	Failure      string
	Latency      time.Duration
	GuardLatency time.Duration
}

type Barrier struct {
	Gen         Generation
	OperationID OperationID
	Required    map[string]struct{}
	ACKs        map[string]Generation
	Complete    bool
	CompletedAt time.Duration
}

type Cluster struct {
	cfg         Config
	rng         *rand.Rand
	sched       *Scheduler
	store       *Store
	fabric      *Enforcer
	agents      map[NodeID]*Enforcer
	missed      map[NodeID][]*ACL
	ops         map[OperationID]*ScaleOperation
	barriers    map[Generation]*Barrier
	violations  []Violation
	convergence []ConvergenceRecord
	metrics     Metrics
	opSeq       uint64
	packetSeq   uint64
	mu          sync.Mutex
}

func NewCluster(cfg Config, policy PolicyDocument, nodes []NodeState, endpoints []Endpoint) *Cluster {
	cfg = cfg.withDefaults()
	store := NewStore(policy, nodes, endpoints)
	cluster := &Cluster{
		cfg:      cfg,
		rng:      rand.New(rand.NewSource(cfg.Seed)),
		sched:    NewScheduler(),
		store:    store,
		fabric:   NewEnforcer("fabric", store.CurrentACL()),
		agents:   make(map[NodeID]*Enforcer, len(nodes)),
		missed:   make(map[NodeID][]*ACL),
		ops:      make(map[OperationID]*ScaleOperation),
		barriers: make(map[Generation]*Barrier),
	}
	for _, node := range nodes {
		cluster.agents[node.ID] = NewEnforcer(enforcerID(node.ID), store.CurrentACL())
	}
	return cluster
}

func enforcerID(node NodeID) string { return "node:" + string(node) }

func (c *Cluster) Now() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sched.Now()
}

func (c *Cluster) Store() *Store { return c.store }

func (c *Cluster) Advance(delta time.Duration) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sched.Advance(delta, c.handleEventLocked)
}

func (c *Cluster) WaitOperation(op *ScaleOperation) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sched.AdvanceUntil(op.Deadline, func() bool { return op.Done }, c.handleEventLocked)
	return op.Succeeded
}

func (c *Cluster) ReconnectNode(nodeID NodeID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.store.SetNodeOnline(nodeID, true)
	c.sched.ScheduleAfter(c.cfg.ReconnectDelay, &Event{Type: EventReconnect, Node: nodeID})
}

func (c *Cluster) SetNodeOffline(nodeID NodeID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.store.SetNodeOnline(nodeID, false)
}

func (c *Cluster) NodeGeneration(nodeID NodeID) Generation {
	c.mu.Lock()
	defer c.mu.Unlock()
	if agent, ok := c.agents[nodeID]; ok {
		return agent.Generation()
	}
	return 0
}

func (c *Cluster) FabricGeneration() Generation {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fabric.Generation()
}

func (c *Cluster) MissedSnapshotCount(nodeID NodeID) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.missed[nodeID])
}

func (c *Cluster) Violations() []Violation {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Violation(nil), c.violations...)
}

func (c *Cluster) ConvergenceRecords() []ConvergenceRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ConvergenceRecord(nil), c.convergence...)
}

func (c *Cluster) MetricsSnapshot() Metrics {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.metrics
}

func (c *Cluster) Probe(packet Packet, round int) ProbeRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.packetSeq++
	if packet.ID == "" {
		packet.ID = fmt.Sprintf("packet-%d", c.packetSeq)
	}
	packet.At = c.sched.Now()

	hopIDs := []string{"fabric"}
	if endpoint, ok := c.store.EndpointByIP(packet.SourceIP); ok {
		hopIDs = append(hopIDs, enforcerID(endpoint.Node))
	}
	if endpoint, ok := c.store.EndpointByIP(packet.DestinationIP); ok {
		hopIDs = append(hopIDs, enforcerID(endpoint.Node))
	}
	hopIDs = uniqueStrings(hopIDs)

	decisions := make([]Decision, 0, len(hopIDs))
	admitted := true
	for _, id := range hopIDs {
		enforcer := c.enforcerByIDLocked(id)
		if enforcer == nil {
			continue
		}
		decision := enforcer.Decide(packet)
		decisions = append(decisions, decision)
		if !decision.Allow {
			admitted = false
		}
	}

	expected := c.store.CurrentACL().Decide(packet)
	record := ProbeRecord{
		Packet:       packet,
		Decision:     decisions[0],
		Expected:     expected,
		HopDecisions: decisions,
	}
	if len(decisions) > 0 {
		record.Decision = decisions[len(decisions)-1]
	}
	record.Violation = admitted && !expected.Allow

	c.metrics.PacketsProbed++
	if admitted {
		c.metrics.PacketsAllowed++
	} else {
		c.metrics.PacketsDenied++
	}
	if record.Violation {
		c.metrics.Violations++
		c.violations = append(c.violations, Violation{
			At:          packet.At,
			Round:       round,
			PacketID:    packet.ID,
			SourceIP:    packet.SourceIP,
			DestIP:      packet.DestinationIP,
			Enforcer:    record.Decision.Enforcer,
			RuleID:      record.Decision.RuleID,
			ActualGen:   record.Decision.Generation,
			ExpectedGen: expected.Generation,
			Detail:      "data path admitted packet denied by committed policy",
		})
	}
	return record
}

func (c *Cluster) StartScaleOutNode(round int, node NodeState, endpoints []Endpoint) (*ScaleOperation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.store.Node(node.ID); !exists {
		c.store.AddNode(node)
		c.agents[node.ID] = NewEnforcer(enforcerID(node.ID), c.store.CurrentACL())
	}
	for _, endpoint := range endpoints {
		endpoint.Node = node.ID
		c.store.AddEndpoint(endpoint)
	}
	generation := c.store.AllocateGeneration()
	acl := c.store.CompileCurrent(generation, nil, c.sched.Now())
	op := c.newOperationLocked(round, "scale-out", endpointIDs(endpoints), PhaseRollout)
	op.FinalGen = generation
	op.FinalACL = acl
	c.publishLocked(op, acl)
	return op, nil
}

func (c *Cluster) StartScaleInNode(round int, nodeID NodeID) (*ScaleOperation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	node, ok := c.store.Node(nodeID)
	if !ok {
		return nil, fmt.Errorf("node %q is not registered", nodeID)
	}
	endpoints := c.store.EndpointsOnNode(nodeID)
	ids := make([]EndpointID, 0, len(endpoints))
	guards := make([]GuardTarget, 0, len(endpoints))
	for _, endpoint := range endpoints {
		ids = append(ids, endpoint.ID)
		guards = append(guards, GuardTarget{
			EndpointID: endpoint.ID,
			Node:       nodeID,
			IP:         endpoint.IP,
			Reason:     "scale-in retirement fence",
		})
	}
	c.store.MarkRetiring(ids)
	guardGeneration := c.store.AllocateGeneration()
	guardACL := c.store.CompileCurrent(guardGeneration, guards, c.sched.Now())
	op := c.newOperationLocked(round, "scale-in", ids, PhaseGuard)
	op.Node = nodeID
	op.GuardGen = guardGeneration
	op.GuardACL = guardACL
	_ = node
	c.publishLocked(op, guardACL)
	return op, nil
}

func (c *Cluster) StartPolicyUpdate(round int, mutate func(PolicyDocument) PolicyDocument) (*ScaleOperation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	updated := mutate(c.store.Policy())
	generation := c.store.AllocateGeneration()
	acl := c.store.CompilePolicy(generation, updated, c.sched.Now())
	op := c.newOperationLocked(round, "policy-update", nil, PhaseRollout)
	op.FinalGen = generation
	op.FinalACL = acl
	op.Kind = "policy-update"
	c.publishLocked(op, acl)
	return op, nil
}

func (c *Cluster) ApplyPolicySynchronously(policy PolicyDocument) *ACL {
	c.mu.Lock()
	defer c.mu.Unlock()
	generation := c.store.AllocateGeneration()
	acl := c.store.CompilePolicy(generation, policy, c.sched.Now())
	c.store.CommitPolicy(policy, acl)
	for _, enforcer := range c.enforcerMapLocked() {
		enforcer.Apply(acl)
	}
	return acl
}

func (c *Cluster) newOperationLocked(round int, kind string, targets []EndpointID, phase OperationPhase) *ScaleOperation {
	c.opSeq++
	op := &ScaleOperation{
		ID:        OperationID(fmt.Sprintf("op-%d", c.opSeq)),
		Round:     round,
		Kind:      kind,
		StartedAt: c.sched.Now(),
		Deadline:  c.sched.Now() + c.cfg.Limit,
		Phase:     phase,
		Targets:   append([]EndpointID(nil), targets...),
		Barriers:  make(map[Generation]*Barrier),
	}
	c.ops[op.ID] = op
	return op
}

func (c *Cluster) publishLocked(op *ScaleOperation, acl *ACL) {
	required := make(map[string]struct{})
	targets := []string{"fabric"}
	required["fabric"] = struct{}{}

	nodes := c.store.Nodes()
	nodeIDs := make([]NodeID, 0, len(nodes))
	for id := range nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Slice(nodeIDs, func(i, j int) bool { return nodeIDs[i] < nodeIDs[j] })
	for _, nodeID := range nodeIDs {
		targetID := enforcerID(nodeID)
		state := nodes[nodeID]
		if state.Online {
			targets = append(targets, targetID)
			required[targetID] = struct{}{}
			c.schedulePushLocked(targetID, acl, op.ID)
		} else {
			c.missed[nodeID] = append(c.missed[nodeID], acl)
		}
	}
	c.schedulePushLocked("fabric", acl, op.ID)

	barrier := &Barrier{
		Gen:         acl.Generation,
		OperationID: op.ID,
		Required:    required,
		ACKs:        make(map[string]Generation, len(required)),
	}
	c.barriers[acl.Generation] = barrier
	op.Barriers[acl.Generation] = barrier
	c.metrics.Rollouts++
}

func (c *Cluster) schedulePushLocked(target string, acl *ACL, operationID OperationID) {
	delay := c.cfg.BaseDelivery + time.Duration(c.rng.Int63n(int64(c.cfg.DeliveryJitter+1)))
	c.sched.ScheduleAfter(delay, &Event{
		Type:        EventPolicyPush,
		To:          target,
		OperationID: operationID,
		Generation:  acl.Generation,
		ACL:         acl,
	})
}

func (c *Cluster) handleEventLocked(event *Event) {
	switch event.Type {
	case EventPolicyPush:
		enforcer := c.enforcerByIDLocked(event.To)
		if enforcer == nil {
			return
		}
		enforcer.Apply(event.ACL)
		ackDelay := c.cfg.ApplyDelay + c.cfg.AckDelay + time.Duration(c.rng.Int63n(int64(4*time.Millisecond)+1))
		c.sched.ScheduleAfter(ackDelay, &Event{
			Type:              EventAck,
			From:              event.To,
			To:                "controller",
			OperationID:       event.OperationID,
			Generation:        event.Generation,
			AppliedGeneration: enforcer.Generation(),
		})
	case EventAck:
		barrier := c.barriers[event.Generation]
		if barrier == nil {
			return
		}
		barrier.ACKs[event.From] = event.AppliedGeneration
		c.metrics.BarrierACKs++
		c.checkBarrierLocked(barrier)
	case EventReconnect:
		c.flushMissedLocked(event.Node)
	}
}

func (c *Cluster) flushMissedLocked(nodeID NodeID) {
	agent := c.agents[nodeID]
	if agent == nil {
		return
	}
	missed := c.missed[nodeID]
	for _, acl := range missed {
		agent.Apply(acl)
		c.metrics.CatchUps++
	}
	c.missed[nodeID] = nil
}

func (c *Cluster) checkBarrierLocked(barrier *Barrier) {
	if barrier.Complete {
		return
	}
	for target := range barrier.Required {
		applied, ok := barrier.ACKs[target]
		if !ok || applied < barrier.Gen {
			return
		}
	}
	barrier.Complete = true
	barrier.CompletedAt = c.sched.Now()
	c.completeBarrierLocked(barrier)
}

func (c *Cluster) completeBarrierLocked(barrier *Barrier) {
	op := c.ops[barrier.OperationID]
	if op == nil || op.Done {
		return
	}
	switch op.Phase {
	case PhaseRollout:
		c.store.CommitACL(op.FinalACL)
		c.finishOperationLocked(op, op.FinalGen)
	case PhaseGuard:
		c.store.CommitACL(op.GuardACL)
		op.GuardLatency = c.sched.Now() - op.StartedAt
		c.store.RemoveEndpoints(op.Targets, c.sched.Now(), op.GuardGen)
		finalGeneration := c.store.AllocateGeneration()
		finalACL := c.store.CompileCurrent(finalGeneration, nil, c.sched.Now())
		op.FinalGen = finalGeneration
		op.FinalACL = finalACL
		op.Phase = PhaseFinal
		c.publishLocked(op, finalACL)
	case PhaseFinal:
		c.store.CommitACL(op.FinalACL)
		if op.Node != "" {
			c.store.RemoveNode(op.Node)
		}
		c.finishOperationLocked(op, op.FinalGen)
	}
}

func (c *Cluster) finishOperationLocked(op *ScaleOperation, generation Generation) {
	op.Done = true
	op.Succeeded = true
	op.Phase = PhaseDone
	op.Latency = c.sched.Now() - op.StartedAt
	if op.Latency > c.metrics.MaxConvergence {
		c.metrics.MaxConvergence = op.Latency
	}
	c.convergence = append(c.convergence, ConvergenceRecord{
		Round:        op.Round,
		Operation:    op.ID,
		Kind:         op.Kind,
		StartedAt:    op.StartedAt,
		CompletedAt:  c.sched.Now(),
		Latency:      op.Latency,
		GuardLatency: op.GuardLatency,
		Generation:   generation,
		Targets:      len(op.Targets),
	})
}

func (c *Cluster) enforcerByIDLocked(id string) *Enforcer {
	if id == "fabric" {
		return c.fabric
	}
	if len(id) > 5 && id[:5] == "node:" {
		return c.agents[NodeID(id[5:])]
	}
	return nil
}

func (c *Cluster) enforcerMapLocked() map[string]*Enforcer {
	result := make(map[string]*Enforcer, len(c.agents)+1)
	result["fabric"] = c.fabric
	for nodeID, enforcer := range c.agents {
		result[enforcerID(nodeID)] = enforcer
	}
	return result
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := values[:0]
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func endpointIDs(endpoints []Endpoint) []EndpointID {
	result := make([]EndpointID, 0, len(endpoints))
	for _, endpoint := range endpoints {
		result = append(result, endpoint.ID)
	}
	return result
}
