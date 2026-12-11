package netpolicyguard

import "time"

const (
	ConvergenceLimit     = 5 * time.Second
	LegacyStaleWindow    = 15 * time.Second
	TenScaleRounds       = 10
	DefaultProbeInterval = 10 * time.Millisecond
)

type NodeID string
type EndpointID string
type PolicyID string
type RuleID string
type Generation uint64
type OperationID string

type Action uint8

const (
	ActionDeny Action = iota
	ActionAllow
)

func (a Action) String() string {
	if a == ActionAllow {
		return "allow"
	}
	return "deny"
}

type Direction uint8

const (
	DirectionAny Direction = iota
	DirectionIngress
	DirectionEgress
)

func (d Direction) String() string {
	switch d {
	case DirectionIngress:
		return "ingress"
	case DirectionEgress:
		return "egress"
	default:
		return "any"
	}
}

type Protocol string

const (
	ProtocolAny  Protocol = "ANY"
	ProtocolTCP  Protocol = "TCP"
	ProtocolUDP  Protocol = "UDP"
	ProtocolICMP Protocol = "ICMP"
)

type PortRange struct {
	First uint16
	Last  uint16
}

func (r PortRange) Contains(port uint16) bool {
	return port >= r.First && port <= r.Last
}

type PeerSelector struct {
	All         bool
	Labels      map[string]string
	EndpointIDs []EndpointID
	IPs         []string
}

func (s PeerSelector) matchesEndpoint(endpoint Endpoint) bool {
	if s.All {
		return true
	}
	if len(s.EndpointIDs) > 0 {
		for _, id := range s.EndpointIDs {
			if id == endpoint.ID {
				return true
			}
		}
	}
	if len(s.Labels) > 0 {
		for key, value := range s.Labels {
			if endpoint.Labels[key] != value {
				return false
			}
		}
		return true
	}
	return false
}

func (s PeerSelector) matchesIP(ip string) bool {
	if s.All {
		return true
	}
	for _, candidate := range s.IPs {
		if candidate == ip {
			return true
		}
	}
	return false
}

type Rule struct {
	ID               RuleID
	Name             string
	Action           Action
	Direction        Direction
	Source           PeerSelector
	Destination      PeerSelector
	Protocol         Protocol
	DestinationPorts []PortRange
	Priority         int
}

type PolicyDocument struct {
	ID            PolicyID
	Name          string
	DefaultAction Action
	Rules         []Rule
}

func (p PolicyDocument) Clone() PolicyDocument {
	clone := p
	clone.Rules = append([]Rule(nil), p.Rules...)
	for i := range clone.Rules {
		clone.Rules[i].Source.Labels = cloneStringMap(clone.Rules[i].Source.Labels)
		clone.Rules[i].Source.EndpointIDs = append([]EndpointID(nil), clone.Rules[i].Source.EndpointIDs...)
		clone.Rules[i].Source.IPs = append([]string(nil), clone.Rules[i].Source.IPs...)
		clone.Rules[i].Destination.Labels = cloneStringMap(clone.Rules[i].Destination.Labels)
		clone.Rules[i].Destination.EndpointIDs = append([]EndpointID(nil), clone.Rules[i].Destination.EndpointIDs...)
		clone.Rules[i].Destination.IPs = append([]string(nil), clone.Rules[i].Destination.IPs...)
		clone.Rules[i].DestinationPorts = append([]PortRange(nil), clone.Rules[i].DestinationPorts...)
	}
	return clone
}

func cloneStringMap(input map[string]string) map[string]string {
	if input == nil {
		return nil
	}
	output := make(map[string]string, len(input))
	for key, value := range input {
		output[key] = value
	}
	return output
}

type Endpoint struct {
	ID       EndpointID
	Node     NodeID
	IP       string
	Labels   map[string]string
	Active   bool
	Retiring bool
}

func (e Endpoint) Clone() Endpoint {
	e.Labels = cloneStringMap(e.Labels)
	return e
}

type NodeState struct {
	ID         NodeID
	IP         string
	Online     bool
	Fenced     bool
	Registered time.Duration
}

type Tombstone struct {
	EndpointID EndpointID
	Node       NodeID
	IP         string
	RemovedAt  time.Duration
	Generation Generation
}

type GuardTarget struct {
	EndpointID EndpointID
	Node       NodeID
	IP         string
	Reason     string
}

type Packet struct {
	ID              string
	SourceIP        string
	DestinationIP   string
	Protocol        Protocol
	SourcePort      uint16
	DestinationPort uint16
	At              time.Duration
}

type Decision struct {
	Allow      bool
	Action     Action
	RuleID     RuleID
	Generation Generation
	Enforcer   string
	Reason     string
}

type ProbeRecord struct {
	Packet       Packet
	Decision     Decision
	Expected     Decision
	Violation    bool
	HopDecisions []Decision
}

type Violation struct {
	At          time.Duration
	Round       int
	PacketID    string
	SourceIP    string
	DestIP      string
	Enforcer    string
	RuleID      RuleID
	ActualGen   Generation
	ExpectedGen Generation
	Detail      string
}

type ConvergenceRecord struct {
	Round        int
	Operation    OperationID
	Kind         string
	StartedAt    time.Duration
	CompletedAt  time.Duration
	Latency      time.Duration
	GuardLatency time.Duration
	Generation   Generation
	Targets      int
}

type Metrics struct {
	PacketsProbed  int64
	PacketsAllowed int64
	PacketsDenied  int64
	Violations     int64
	Rollouts       int64
	BarrierACKs    int64
	CatchUps       int64
	MaxConvergence time.Duration
}
