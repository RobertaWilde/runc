package netpolicyguard

import (
	"fmt"
	"hash/fnv"
	"sort"
	"strconv"
	"strings"
	"time"
)

type CompiledRule struct {
	ID               RuleID
	Priority         int
	Allow            bool
	Direction        Direction
	SourceAll        bool
	SourceIPs        map[string]struct{}
	DestinationAll   bool
	DestinationIPs   map[string]struct{}
	Protocol         Protocol
	DestinationPorts []PortRange
}

func (r CompiledRule) matches(packet Packet) bool {
	if r.Protocol != ProtocolAny && r.Protocol != packet.Protocol {
		return false
	}
	if !r.peerMatches(r.SourceAll, r.SourceIPs, packet.SourceIP) {
		return false
	}
	if !r.peerMatches(r.DestinationAll, r.DestinationIPs, packet.DestinationIP) {
		return false
	}
	if len(r.DestinationPorts) > 0 {
		matched := false
		for _, portRange := range r.DestinationPorts {
			if portRange.Contains(packet.DestinationPort) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func (r CompiledRule) peerMatches(all bool, peers map[string]struct{}, ip string) bool {
	if all {
		return true
	}
	_, ok := peers[ip]
	return ok
}

type ACL struct {
	PolicyID   PolicyID
	Generation Generation
	Default    Action
	Rules      []CompiledRule
	Checksum   uint64
	Guard      bool
	CreatedAt  time.Duration
}

func (a *ACL) Decide(packet Packet) Decision {
	for _, rule := range a.Rules {
		if rule.matches(packet) {
			action := ActionDeny
			if rule.Allow {
				action = ActionAllow
			}
			return Decision{
				Allow:      rule.Allow,
				Action:     action,
				RuleID:     rule.ID,
				Generation: a.Generation,
				Reason:     "matched rule " + string(rule.ID),
			}
		}
	}
	allow := a.Default == ActionAllow
	return Decision{
		Allow:      allow,
		Action:     a.Default,
		RuleID:     "default",
		Generation: a.Generation,
		Reason:     "default action " + a.Default.String(),
	}
}

func CompileACL(generation Generation, document PolicyDocument, endpoints map[EndpointID]Endpoint, tombstones map[EndpointID]Tombstone, guards []GuardTarget, createdAt time.Duration) *ACL {
	acl := &ACL{
		PolicyID:   document.ID,
		Generation: generation,
		Default:    document.DefaultAction,
		CreatedAt:  createdAt,
	}

	priority := 10_000
	for _, tombstone := range sortedTombstones(tombstones) {
		acl.Rules = append(acl.Rules, guardRules(RuleID("tombstone-src:"+string(tombstone.EndpointID)), priority, tombstone.IP)...)
		priority++
		acl.Rules = append(acl.Rules, guardRules(RuleID("tombstone-dst:"+string(tombstone.EndpointID)), priority, tombstone.IP)...)
		priority++
	}
	for _, target := range guards {
		acl.Guard = true
		acl.Rules = append(acl.Rules, guardRules(RuleID("guard-src:"+string(target.EndpointID)), priority, target.IP)...)
		priority++
		acl.Rules = append(acl.Rules, guardRules(RuleID("guard-dst:"+string(target.EndpointID)), priority, target.IP)...)
		priority++
	}

	for _, rule := range document.Rules {
		compiled := CompiledRule{
			ID:               rule.ID,
			Priority:         rule.Priority,
			Allow:            rule.Action == ActionAllow,
			Direction:        rule.Direction,
			Protocol:         rule.Protocol,
			DestinationPorts: append([]PortRange(nil), rule.DestinationPorts...),
			SourceAll:        rule.Source.All,
			DestinationAll:   rule.Destination.All,
			SourceIPs:        resolvePeer(rule.Source, endpoints),
			DestinationIPs:   resolvePeer(rule.Destination, endpoints),
		}
		if compiled.SourceAll {
			compiled.SourceIPs = nil
		}
		if compiled.DestinationAll {
			compiled.DestinationIPs = nil
		}
		acl.Rules = append(acl.Rules, compiled)
	}

	sort.SliceStable(acl.Rules, func(i, j int) bool {
		if acl.Rules[i].Priority != acl.Rules[j].Priority {
			return acl.Rules[i].Priority > acl.Rules[j].Priority
		}
		return acl.Rules[i].ID < acl.Rules[j].ID
	})
	acl.Checksum = checksumACL(acl)
	return acl
}

func guardRules(id RuleID, priority int, ip string) []CompiledRule {
	return []CompiledRule{
		{
			ID: id + "-from", Priority: priority, Allow: false, Direction: DirectionAny,
			SourceIPs: map[string]struct{}{ip: {}}, DestinationAll: true,
			Protocol: ProtocolAny,
		},
		{
			ID: id + "-to", Priority: priority, Allow: false, Direction: DirectionAny,
			SourceAll: true, DestinationIPs: map[string]struct{}{ip: {}},
			Protocol: ProtocolAny,
		},
	}
}

func resolvePeer(selector PeerSelector, endpoints map[EndpointID]Endpoint) map[string]struct{} {
	if selector.All {
		return nil
	}
	ips := make(map[string]struct{})
	for _, endpoint := range endpoints {
		if !endpoint.Active {
			continue
		}
		if selector.matchesEndpoint(endpoint) {
			ips[endpoint.IP] = struct{}{}
		}
	}
	for _, ip := range selector.IPs {
		ips[ip] = struct{}{}
	}
	if len(ips) == 0 {
		return nil
	}
	return ips
}

func sortedTombstones(tombstones map[EndpointID]Tombstone) []Tombstone {
	result := make([]Tombstone, 0, len(tombstones))
	for _, tombstone := range tombstones {
		result = append(result, tombstone)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].EndpointID < result[j].EndpointID
	})
	return result
}

func checksumACL(acl *ACL) uint64 {
	hash := fnv.New64a()
	_, _ = fmt.Fprintf(hash, "%d|%s|%d|%d|", acl.Generation, acl.PolicyID, acl.Default, len(acl.Rules))
	for _, rule := range acl.Rules {
		_, _ = fmt.Fprintf(hash, "%s,%d,%d,%d,%s,%s,%s,%s;",
			rule.ID, rule.Priority, boolToInt(rule.Allow), rule.Direction,
			peerChecksum(rule.SourceAll, rule.SourceIPs),
			peerChecksum(rule.DestinationAll, rule.DestinationIPs),
			rule.Protocol, portsChecksum(rule.DestinationPorts))
	}
	return hash.Sum64()
}

func peerChecksum(all bool, peers map[string]struct{}) string {
	if all {
		return "*"
	}
	values := make([]string, 0, len(peers))
	for ip := range peers {
		values = append(values, ip)
	}
	sort.Strings(values)
	return strings.Join(values, ",")
}

func portsChecksum(ranges []PortRange) string {
	parts := make([]string, 0, len(ranges))
	for _, portRange := range ranges {
		parts = append(parts, strconv.Itoa(int(portRange.First))+"-"+strconv.Itoa(int(portRange.Last)))
	}
	return strings.Join(parts, ",")
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
