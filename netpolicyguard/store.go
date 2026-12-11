package netpolicyguard

import (
	"sort"
	"sync"
	"time"
)

type Store struct {
	mu         sync.RWMutex
	generation Generation
	revision   uint64
	policy     PolicyDocument
	nodes      map[NodeID]NodeState
	endpoints  map[EndpointID]Endpoint
	tombstones map[EndpointID]Tombstone
	current    *ACL
	history    []*ACL
}

func NewStore(policy PolicyDocument, nodes []NodeState, endpoints []Endpoint) *Store {
	store := &Store{
		generation: 1,
		policy:     policy.Clone(),
		nodes:      make(map[NodeID]NodeState, len(nodes)),
		endpoints:  make(map[EndpointID]Endpoint, len(endpoints)),
		tombstones: make(map[EndpointID]Tombstone),
	}
	for _, node := range nodes {
		store.nodes[node.ID] = node
	}
	for _, endpoint := range endpoints {
		store.endpoints[endpoint.ID] = endpoint.Clone()
	}
	store.current = CompileACL(1, store.policy, store.endpoints, store.tombstones, nil, 0)
	store.history = []*ACL{store.current}
	return store
}

func (s *Store) CurrentACL() *ACL {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current
}

func (s *Store) Generation() Generation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.generation
}

func (s *Store) Revision() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revision
}

func (s *Store) Policy() PolicyDocument {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy.Clone()
}

func (s *Store) Nodes() map[NodeID]NodeState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[NodeID]NodeState, len(s.nodes))
	for id, node := range s.nodes {
		result[id] = node
	}
	return result
}

func (s *Store) Node(id NodeID) (NodeState, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	node, ok := s.nodes[id]
	return node, ok
}

func (s *Store) Endpoints() []Endpoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]Endpoint, 0, len(s.endpoints))
	for _, endpoint := range s.endpoints {
		result = append(result, endpoint.Clone())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func (s *Store) EndpointsOnNode(nodeID NodeID) []Endpoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []Endpoint
	for _, endpoint := range s.endpoints {
		if endpoint.Node == nodeID {
			result = append(result, endpoint.Clone())
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func (s *Store) EndpointByIP(ip string) (Endpoint, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, endpoint := range s.endpoints {
		if endpoint.IP == ip {
			return endpoint.Clone(), true
		}
	}
	return Endpoint{}, false
}

func (s *Store) EndpointMaps() (map[EndpointID]Endpoint, map[EndpointID]Tombstone) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	endpoints := make(map[EndpointID]Endpoint, len(s.endpoints))
	for id, endpoint := range s.endpoints {
		endpoints[id] = endpoint.Clone()
	}
	tombstones := make(map[EndpointID]Tombstone, len(s.tombstones))
	for id, tombstone := range s.tombstones {
		tombstones[id] = tombstone
	}
	return endpoints, tombstones
}

func (s *Store) AddNode(node NodeState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodes[node.ID] = node
}

func (s *Store) RemoveNode(id NodeID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nodes, id)
}

func (s *Store) SetNodeOnline(id NodeID, online bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	node := s.nodes[id]
	node.Online = online
	s.nodes[id] = node
}

func (s *Store) AddEndpoint(endpoint Endpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	endpoint.Active = true
	s.endpoints[endpoint.ID] = endpoint.Clone()
}

func (s *Store) MarkRetiring(ids []EndpointID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		endpoint, ok := s.endpoints[id]
		if !ok {
			continue
		}
		endpoint.Retiring = true
		s.endpoints[id] = endpoint
	}
}

func (s *Store) RemoveEndpoints(ids []EndpointID, at time.Duration, generation Generation) []Tombstone {
	s.mu.Lock()
	defer s.mu.Unlock()
	tombstones := make([]Tombstone, 0, len(ids))
	for _, id := range ids {
		endpoint, ok := s.endpoints[id]
		if !ok {
			continue
		}
		tombstone := Tombstone{
			EndpointID: endpoint.ID,
			Node:       endpoint.Node,
			IP:         endpoint.IP,
			RemovedAt:  at,
			Generation: generation,
		}
		s.tombstones[id] = tombstone
		delete(s.endpoints, id)
		tombstones = append(tombstones, tombstone)
	}
	return tombstones
}

func (s *Store) AddRule(rule Rule) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy.Rules = append(s.policy.Rules, rule)
	s.revision++
	return s.revision
}

func (s *Store) ReplacePolicy(policy PolicyDocument) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy = policy.Clone()
	s.revision++
	return s.revision
}

func (s *Store) AllocateGeneration() Generation {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation++
	return s.generation
}

func (s *Store) CompileCurrent(generation Generation, guards []GuardTarget, at time.Duration) *ACL {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return CompileACL(generation, s.policy, s.endpoints, s.tombstones, guards, at)
}

func (s *Store) CompilePolicy(generation Generation, policy PolicyDocument, at time.Duration) *ACL {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return CompileACL(generation, policy, s.endpoints, s.tombstones, nil, at)
}

func (s *Store) CommitACL(acl *ACL) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if acl.Generation > s.generation {
		s.generation = acl.Generation
	}
	s.current = acl
	s.history = append(s.history, acl)
}

func (s *Store) CommitPolicy(policy PolicyDocument, acl *ACL) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy = policy.Clone()
	if acl.Generation > s.generation {
		s.generation = acl.Generation
	}
	s.current = acl
	s.history = append(s.history, acl)
}
