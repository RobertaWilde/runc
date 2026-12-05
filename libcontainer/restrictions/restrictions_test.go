package restrictions

import (
	"errors"
	"testing"
	"time"

	devices "github.com/opencontainers/cgroups/devices/config"
)

func charRule(major, minor int64, permissions devices.Permissions) *devices.Rule {
	return &devices.Rule{
		Type:        devices.CharDevice,
		Major:       major,
		Minor:       minor,
		Permissions: permissions,
		Allow:       true,
	}
}

func TestChildLayerCannotWidenParentRule(t *testing.T) {
	layers := []Layer{
		{
			Name:  "parent",
			Rules: []*devices.Rule{charRule(1, 1, "r")},
		},
		{
			Name:  "child",
			Rules: []*devices.Rule{charRule(1, devices.Wildcard, "rwm")},
		},
	}

	err := ValidateInheritance(layers)
	if !errors.Is(err, ErrInheritanceBroken) {
		t.Fatalf("expected ErrInheritanceBroken, got %v", err)
	}

	var inheritanceErr *InheritanceError
	if !errors.As(err, &inheritanceErr) {
		t.Fatalf("expected *InheritanceError, got %T", err)
	}
	if len(inheritanceErr.Breaks) != 1 {
		t.Fatalf("expected one break, got %d", len(inheritanceErr.Breaks))
	}
	br := inheritanceErr.Breaks[0]
	if br.Layer != 1 || br.RuleIndex != 0 || br.ParentLayer != 0 {
		t.Fatalf("unexpected break location: %+v", br)
	}
}

func TestParentRuleDeletionBreaksInheritance(t *testing.T) {
	rule := charRule(1, 1, "r")
	layers := []Layer{
		{Name: "root", Rules: []*devices.Rule{rule}},
		{Name: "parent"},
		{Name: "child", Rules: []*devices.Rule{rule}},
	}

	err := ValidateInheritance(layers)
	if !errors.Is(err, ErrInheritanceBroken) {
		t.Fatalf("expected ErrInheritanceBroken, got %v", err)
	}

	breaks, err := DetectBreaks(layers)
	if err != nil {
		t.Fatal(err)
	}
	if len(breaks) != 1 {
		t.Fatalf("expected one break, got %d", len(breaks))
	}
	if breaks[0].Layer != 2 || breaks[0].ParentLayer != 1 {
		t.Fatalf("unexpected break: %+v", breaks[0])
	}
}

func TestChildCannotReallowParentDeniedAccess(t *testing.T) {
	layers := []Layer{
		{
			Name: "parent",
			Rules: []*devices.Rule{
				{
					Type:        devices.CharDevice,
					Major:       1,
					Minor:       1,
					Permissions: "r",
				},
			},
		},
		{
			Name:  "child",
			Rules: []*devices.Rule{charRule(1, 1, "r")},
		},
	}

	err := ValidateInheritance(layers)
	if !errors.Is(err, ErrInheritanceBroken) {
		t.Fatalf("expected re-allow to break inheritance, got %v", err)
	}
}

func TestSameRuleAcrossMultipleLayers(t *testing.T) {
	rule := charRule(1, 1, "rwm")
	layers := []Layer{
		{Name: "root", Rules: []*devices.Rule{rule}},
		{Name: "parent", Rules: []*devices.Rule{rule}},
		{Name: "child", Rules: []*devices.Rule{rule}},
	}

	if err := ValidateInheritance(layers); err != nil {
		t.Fatalf("expected inheritance to be valid, got %v", err)
	}

	graph, err := Expand(layers)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Rules) != 3 {
		t.Fatalf("expected three expanded rules, got %d", len(graph.Rules))
	}
	if len(graph.Coverage) != 3 {
		t.Fatalf("expected three coverage relations, got %d", len(graph.Coverage))
	}
	for i, coverage := range graph.Coverage {
		if !coverage.Covered {
			t.Fatalf("coverage %d unexpectedly broken: %+v", i, coverage)
		}
		if i > 0 && (coverage.ParentLayer != i-1 || coverage.ParentRuleIndex != 0) {
			t.Fatalf("coverage %d has wrong parent: %+v", i, coverage)
		}
	}
}

func TestEmptyRuleSets(t *testing.T) {
	testCases := []struct {
		name   string
		layers []Layer
	}{
		{name: "nil layers"},
		{name: "no layers"},
		{
			name: "empty layers",
			layers: []Layer{
				{Name: "root"},
				{Name: "parent"},
				{Name: "child"},
			},
		},
		{
			name: "only root has rules",
			layers: []Layer{
				{Name: "root", Rules: []*devices.Rule{charRule(1, 1, "r")}},
				{Name: "child"},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateInheritance(tc.layers); err != nil {
				t.Fatalf("expected valid empty rule set, got %v", err)
			}
		})
	}
}

func TestWildcardParentCoversConcreteChild(t *testing.T) {
	layers := []Layer{
		{
			Name: "parent",
			Rules: []*devices.Rule{
				{
					Type:  devices.WildcardDevice,
					Major: devices.Wildcard,
					Minor: devices.Wildcard,
					Allow: true,
				},
			},
		},
		{
			Name:  "child",
			Rules: []*devices.Rule{charRule(1, 1, "rwm")},
		},
	}

	if err := ValidateInheritance(layers); err != nil {
		t.Fatalf("expected wildcard rule to cover child, got %v", err)
	}
}

func TestCovers(t *testing.T) {
	testCases := []struct {
		name   string
		parent *devices.Rule
		child  *devices.Rule
		want   bool
	}{
		{
			name:   "exact rule",
			parent: charRule(1, 1, "r"),
			child:  charRule(1, 1, "r"),
			want:   true,
		},
		{
			name:   "wildcard minor",
			parent: charRule(1, devices.Wildcard, "rw"),
			child:  charRule(1, 2, "r"),
			want:   true,
		},
		{
			name:   "child widens permissions",
			parent: charRule(1, 1, "r"),
			child:  charRule(1, 1, "rw"),
		},
		{
			name:   "child widens minor",
			parent: charRule(1, 1, "r"),
			child:  charRule(1, devices.Wildcard, "r"),
		},
		{
			name:   "parent has different type",
			parent: &devices.Rule{Type: devices.BlockDevice, Major: 1, Minor: 1, Permissions: "r"},
			child:  charRule(1, 1, "r"),
		},
		{
			name:   "wildcard parent",
			parent: &devices.Rule{Type: devices.WildcardDevice, Allow: true},
			child:  charRule(1, 1, "rwm"),
			want:   true,
		},
		{
			name:   "child re-allows parent deny",
			parent: &devices.Rule{Type: devices.CharDevice, Major: 1, Minor: 1, Permissions: "r"},
			child:  charRule(1, 1, "r"),
		},
		{
			name:   "child tightens parent allow with deny",
			parent: charRule(1, 1, "rwm"),
			child: &devices.Rule{
				Type:        devices.CharDevice,
				Major:       1,
				Minor:       1,
				Permissions: "r",
			},
			want: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := covers(tc.parent, tc.child); got != tc.want {
				t.Fatalf("covers() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestInvalidRuleIsRejected(t *testing.T) {
	layers := []Layer{
		{
			Name:  "root",
			Rules: []*devices.Rule{nil},
		},
	}

	if _, err := Expand(layers); err == nil {
		t.Fatal("expected nil rule to be rejected")
	}
}

func TestValidateInheritance10000Rules(t *testing.T) {
	const ruleCount = 10_000

	parent := make([]*devices.Rule, ruleCount)
	child := make([]*devices.Rule, ruleCount)
	for i := range ruleCount {
		parent[i] = charRule(int64(i), 0, "rwm")
		child[i] = charRule(int64(i), 0, "rwm")
	}
	layers := []Layer{
		{Name: "parent", Rules: parent},
		{Name: "child", Rules: child},
	}

	start := time.Now()
	if err := ValidateInheritance(layers); err != nil {
		t.Fatalf("expected valid inheritance, got %v", err)
	}
	elapsed := time.Since(start)
	t.Logf("validated %d rules in %v", ruleCount, elapsed)
	if elapsed > 300*time.Millisecond {
		t.Fatalf("validating %d rules took %v; limit is 300ms", ruleCount, elapsed)
	}
}
