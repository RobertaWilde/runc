// Package restrictions validates the inheritance chain of layered restriction
// rules. A child layer may only contain rules whose scope is covered by a rule
// in its immediate parent layer. Rules use the same representation as runc's
// cgroup device rules.
package restrictions

import (
	"errors"
	"fmt"
	"strings"

	devices "github.com/opencontainers/cgroups/devices/config"
)

// ErrInheritanceBroken is returned when a rule in a child layer is not covered
// by any rule in its parent layer.
var ErrInheritanceBroken = errors.New("restriction rule inheritance broken")

const allPermissions = uint8(1<<3 - 1)

// Layer is one level in a restriction inheritance chain. Layers are ordered
// from the root policy to the leaf policy.
type Layer struct {
	Name  string          `json:"name,omitempty"`
	Rules []*devices.Rule `json:"rules,omitempty"`
}

// RuleRef identifies a rule after a layer's rule set has been expanded.
type RuleRef struct {
	Layer     int
	LayerName string
	Index     int
	Rule      *devices.Rule
}

// Coverage is an expanded layer-rule-coverage relation. ParentLayer and
// ParentRuleIndex are -1 when there is no covering parent rule.
type Coverage struct {
	Rule            RuleRef
	ParentLayer     int
	ParentRuleIndex int
	ParentRule      *devices.Rule
	Covered         bool
}

// Break describes a child rule that is not covered by its parent layer.
type Break struct {
	Layer           int
	LayerName       string
	RuleIndex       int
	Rule            *devices.Rule
	ParentLayer     int
	ParentLayerName string
}

// Graph is the expanded form of a layered rule set.
type Graph struct {
	Layers   []Layer
	Rules    []RuleRef
	Coverage []Coverage
}

// InheritanceError reports all broken links in a restriction inheritance
// chain.
type InheritanceError struct {
	Breaks []Break
}

func (e *InheritanceError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%v: %d rule(s) without parent coverage", ErrInheritanceBroken, len(e.Breaks))
	for i, br := range e.Breaks {
		if i == 3 {
			fmt.Fprintf(&b, "; ...")
			break
		}
		fmt.Fprintf(&b, "; layer %s rule %d (%s) is not covered by parent layer %s",
			layerLabel(br.Layer, br.LayerName), br.RuleIndex, ruleString(br.Rule),
			layerLabel(br.ParentLayer, br.ParentLayerName))
	}
	return b.String()
}

// Unwrap allows callers to use errors.Is(err, ErrInheritanceBroken).
func (e *InheritanceError) Unwrap() error {
	return ErrInheritanceBroken
}

// Expand flattens the layer and rule structure into explicit layer-rule
// references and rule-to-parent-rule coverage relations. Expand does not fail
// on a broken inheritance chain; call Validate to detect breaks.
func Expand(layers []Layer) (*Graph, error) {
	graph := &Graph{
		Layers: append([]Layer(nil), layers...),
	}

	for layerIndex, layer := range layers {
		for ruleIndex, rule := range layer.Rules {
			if err := validateRule(rule); err != nil {
				return nil, fmt.Errorf("layer %s rule %d: %w", layerLabel(layerIndex, layer.Name), ruleIndex, err)
			}
			graph.Rules = append(graph.Rules, RuleRef{
				Layer:     layerIndex,
				LayerName: layer.Name,
				Index:     ruleIndex,
				Rule:      rule,
			})
		}
	}

	for layerIndex, layer := range layers {
		var parentIndex ruleIndex
		if layerIndex > 0 {
			parentIndex = buildIndex(layers[layerIndex-1].Rules)
		}

		for ruleIndex, rule := range layer.Rules {
			coverage := Coverage{
				Rule: RuleRef{
					Layer:     layerIndex,
					LayerName: layer.Name,
					Index:     ruleIndex,
					Rule:      rule,
				},
				ParentLayer:     -1,
				ParentRuleIndex: -1,
			}
			if layerIndex == 0 {
				// A root rule has no parent to cover it.
				coverage.Covered = true
			} else if parent, ok := parentIndex.find(rule); ok {
				coverage.ParentLayer = layerIndex - 1
				coverage.ParentRuleIndex = parent.Index
				coverage.ParentRule = parent.Rule
				coverage.Covered = true
			}
			graph.Coverage = append(graph.Coverage, coverage)
		}
	}

	return graph, nil
}

// Validate checks that every non-root rule is covered by the immediately
// preceding layer. Empty layers and empty rule sets are valid.
func (g *Graph) Validate() error {
	breaks := g.Breaks()
	if len(breaks) == 0 {
		return nil
	}
	return &InheritanceError{Breaks: breaks}
}

// Breaks returns all rules whose parent layer has no covering rule.
func (g *Graph) Breaks() []Break {
	var breaks []Break
	for _, coverage := range g.Coverage {
		if coverage.Covered {
			continue
		}
		parentLayer := coverage.Rule.Layer - 1
		parentLayerName := ""
		if parentLayer >= 0 && parentLayer < len(g.Layers) {
			parentLayerName = g.Layers[parentLayer].Name
		}
		breaks = append(breaks, Break{
			Layer:           coverage.Rule.Layer,
			LayerName:       coverage.Rule.LayerName,
			RuleIndex:       coverage.Rule.Index,
			Rule:            coverage.Rule.Rule,
			ParentLayer:     parentLayer,
			ParentLayerName: parentLayerName,
		})
	}
	return breaks
}

// ValidateInheritance expands and validates a complete rule inheritance
// chain. It is the convenience entry point used before applying rules.
func ValidateInheritance(layers []Layer) error {
	graph, err := Expand(layers)
	if err != nil {
		return err
	}
	return graph.Validate()
}

// DetectBreaks expands a rule inheritance chain and returns every child rule
// that has no covering parent rule. An empty result means the chain is intact.
func DetectBreaks(layers []Layer) ([]Break, error) {
	graph, err := Expand(layers)
	if err != nil {
		return nil, err
	}
	return graph.Breaks(), nil
}

func validateRule(rule *devices.Rule) error {
	if rule == nil {
		return errors.New("nil rule")
	}
	if !rule.Type.CanCgroup() {
		return fmt.Errorf("type %q cannot be used in a cgroup rule", rule.Type)
	}
	if rule.Type == devices.WildcardDevice {
		// Wildcard-type rules intentionally ignore every field except Allow.
		return nil
	}
	if !rule.Permissions.IsValid() || rule.Permissions.IsEmpty() {
		return fmt.Errorf("invalid permissions %q", rule.Permissions)
	}
	if rule.Major < devices.Wildcard {
		return fmt.Errorf("invalid major number %d", rule.Major)
	}
	if rule.Minor < devices.Wildcard {
		return fmt.Errorf("invalid minor number %d", rule.Minor)
	}
	return nil
}

// covers reports whether parent matches every device and access mode matched
// by child. A child may tighten a parent rule, but it cannot re-allow access
// that the parent denied.
func covers(parent, child *devices.Rule) bool {
	if parent.Type == devices.WildcardDevice {
		return !child.Allow || parent.Allow
	}
	if child.Type == devices.WildcardDevice || parent.Type != child.Type {
		return false
	}
	if parent.Major != devices.Wildcard && parent.Major != child.Major {
		return false
	}
	if parent.Minor != devices.Wildcard && parent.Minor != child.Minor {
		return false
	}
	if permissionMask(parent.Permissions)&permissionMask(child.Permissions) != permissionMask(child.Permissions) {
		return false
	}
	return !child.Allow || parent.Allow
}

type ruleKey struct {
	typ   devices.Type
	major int64
	minor int64
}

type ruleLookupKey struct {
	mask  uint8
	allow bool
}

// ruleIndex stores at most one rule for every scope, permission-mask, and
// effect tuple. There are only eight permission masks, so lookup cost is
// bounded even when a layer contains many duplicate or overlapping rules.
type ruleIndex map[ruleKey]map[ruleLookupKey]RuleRef

func buildIndex(rules []*devices.Rule) ruleIndex {
	index := make(ruleIndex)
	for ruleIndex, rule := range rules {
		key := ruleKey{typ: rule.Type, major: rule.Major, minor: rule.Minor}
		mask := permissionMask(rule.Permissions)
		if rule.Type == devices.WildcardDevice {
			key = ruleKey{
				typ:   devices.WildcardDevice,
				major: devices.Wildcard,
				minor: devices.Wildcard,
			}
			mask = allPermissions
		}

		bucket := index[key]
		if bucket == nil {
			bucket = make(map[ruleLookupKey]RuleRef)
			index[key] = bucket
		}
		lookupKey := ruleLookupKey{mask: mask, allow: rule.Allow}
		if _, ok := bucket[lookupKey]; !ok {
			bucket[lookupKey] = RuleRef{Index: ruleIndex, Rule: rule}
		}
	}
	return index
}

func (index ruleIndex) find(child *devices.Rule) (RuleRef, bool) {
	childMask := permissionMask(child.Permissions)
	if child.Type == devices.WildcardDevice {
		childMask = allPermissions
	}

	types := []devices.Type{child.Type}
	if child.Type != devices.WildcardDevice {
		types = append(types, devices.WildcardDevice)
	}
	majors := []int64{child.Major}
	if child.Major != devices.Wildcard {
		majors = append(majors, devices.Wildcard)
	}
	minors := []int64{child.Minor}
	if child.Minor != devices.Wildcard {
		minors = append(minors, devices.Wildcard)
	}

	for _, typ := range types {
		for _, major := range majors {
			for _, minor := range minors {
				bucket := index[ruleKey{typ: typ, major: major, minor: minor}]
				for mask := uint8(1); mask <= allPermissions; mask++ {
					if mask&childMask != childMask {
						continue
					}
					if child.Allow {
						rule, ok := bucket[ruleLookupKey{mask: mask, allow: true}]
						if ok {
							return rule, true
						}
						continue
					}
					// Denying access is allowed regardless of whether the
					// covering parent rule allows or denies it.
					if rule, ok := bucket[ruleLookupKey{mask: mask, allow: true}]; ok {
						return rule, true
					}
					if rule, ok := bucket[ruleLookupKey{mask: mask, allow: false}]; ok {
						return rule, true
					}
				}
			}
		}
	}
	return RuleRef{}, false
}

func permissionMask(permissions devices.Permissions) uint8 {
	var mask uint8
	for _, permission := range permissions {
		switch permission {
		case 'r':
			mask |= 1 << 0
		case 'w':
			mask |= 1 << 1
		case 'm':
			mask |= 1 << 2
		}
	}
	return mask
}

func layerLabel(index int, name string) string {
	if name != "" {
		return fmt.Sprintf("%q", name)
	}
	return fmt.Sprintf("#%d", index)
}

func ruleString(rule *devices.Rule) string {
	if rule == nil {
		return "<nil>"
	}
	return rule.CgroupString()
}
