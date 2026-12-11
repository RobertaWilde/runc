package netpolicyguard

import (
	"container/heap"
	"time"
)

type EventType uint8

const (
	EventPolicyPush EventType = iota
	EventAck
	EventReconnect
)

type Event struct {
	Type              EventType
	Sequence          uint64
	At                time.Duration
	To                string
	From              string
	OperationID       OperationID
	Generation        Generation
	AppliedGeneration Generation
	Node              NodeID
	ACL               *ACL
}

type scheduledEvent struct {
	event *Event
	index int
}

type eventHeap []*scheduledEvent

func (h eventHeap) Len() int { return len(h) }
func (h eventHeap) Less(i, j int) bool {
	if h[i].event.At != h[j].event.At {
		return h[i].event.At < h[j].event.At
	}
	return h[i].event.Sequence < h[j].event.Sequence
}
func (h eventHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *eventHeap) Push(value any) {
	item := value.(*scheduledEvent)
	item.index = len(*h)
	*h = append(*h, item)
}
func (h *eventHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[:n-1]
	return item
}

type Scheduler struct {
	now     time.Duration
	nextSeq uint64
	events  eventHeap
}

func NewScheduler() *Scheduler {
	return &Scheduler{}
}

func (s *Scheduler) Now() time.Duration { return s.now }

func (s *Scheduler) Schedule(at time.Duration, event *Event) {
	s.nextSeq++
	event.Sequence = s.nextSeq
	event.At = at
	heap.Push(&s.events, &scheduledEvent{event: event})
}

func (s *Scheduler) ScheduleAfter(delay time.Duration, event *Event) {
	s.Schedule(s.now+delay, event)
}

func (s *Scheduler) Advance(delta time.Duration, handle func(*Event)) int {
	target := s.now + delta
	processed := 0
	for s.events.Len() > 0 {
		next := heap.Pop(&s.events).(*scheduledEvent)
		if next.event.At > target {
			heap.Push(&s.events, next)
			break
		}
		s.now = next.event.At
		handle(next.event)
		processed++
	}
	s.now = target
	return processed
}

func (s *Scheduler) AdvanceUntil(deadline time.Duration, done func() bool, handle func(*Event)) (time.Duration, bool) {
	for s.events.Len() > 0 {
		if done != nil && done() {
			return s.now, true
		}
		next := heap.Pop(&s.events).(*scheduledEvent)
		if next.event.At > deadline {
			heap.Push(&s.events, next)
			return s.now, false
		}
		s.now = next.event.At
		handle(next.event)
	}
	if done != nil && done() {
		return s.now, true
	}
	return s.now, false
}
