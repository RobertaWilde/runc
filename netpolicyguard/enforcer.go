package netpolicyguard

import "sync/atomic"

type Enforcer struct {
	ID      string
	current atomic.Pointer[ACL]
	applied atomic.Uint64
}

func NewEnforcer(id string, initial *ACL) *Enforcer {
	enforcer := &Enforcer{ID: id}
	if initial != nil {
		enforcer.current.Store(initial)
		enforcer.applied.Store(uint64(initial.Generation))
	}
	return enforcer
}

func (e *Enforcer) Apply(acl *ACL) bool {
	if acl == nil {
		return false
	}
	for {
		current := e.current.Load()
		if current != nil && acl.Generation <= current.Generation {
			return false
		}
		if e.current.CompareAndSwap(current, acl) {
			e.applied.Store(uint64(acl.Generation))
			return true
		}
	}
}

func (e *Enforcer) Generation() Generation {
	return Generation(e.applied.Load())
}

func (e *Enforcer) Snapshot() *ACL {
	return e.current.Load()
}

func (e *Enforcer) Decide(packet Packet) Decision {
	acl := e.Snapshot()
	if acl == nil {
		return Decision{
			Allow:      false,
			Action:     ActionDeny,
			RuleID:     "no-policy",
			Generation: 0,
			Enforcer:   e.ID,
			Reason:     "enforcer has no policy and fails closed",
		}
	}
	decision := acl.Decide(packet)
	decision.Enforcer = e.ID
	return decision
}
