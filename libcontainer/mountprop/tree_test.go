package mountprop

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizePath(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"/abs/path", "/abs/path"},
		{"/abs/but/../unclean", "/abs/unclean"},
		{"/a/./b", "/a/b"},
		{"/a/b/", "/a/b"},
		{"rel/path", "/rel/path"},
		{"./rel/path", "/rel/path"},
		{"../../path", "/path"},
		{"../../a/../b", "/b"},
		{"/", "/"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got, err := NormalizePath(tc.in)
			if err != nil {
				t.Fatalf("NormalizePath(%q) error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizePath(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	if _, err := NormalizePath("   "); err == nil {
		t.Fatal("NormalizePath(blank) expected error, got nil")
	}
}

// TestTreeDuplicateMount covers the "挂载点重复" boundary: identical
// destinations (including lexically equivalent spellings) must be rejected.
func TestTreeDuplicateMount(t *testing.T) {
	duplicates := [][]MountPoint{
		{
			{Path: "/data", Propagation: Propagation{Mode: ModeShared}},
			{Path: "/data", Propagation: Propagation{Mode: ModePrivate}},
		},
		{
			{Path: "/data/"},
			{Path: "/data"},
		},
		{
			{Path: "/a/../data"},
			{Path: "/data"},
		},
		{
			{Path: "/mnt/x"},
			{Path: "/mnt/./x"},
			{Path: "/mnt/x/"},
		},
	}
	for i, points := range duplicates {
		t.Run(fmt.Sprintf("case-%d", i), func(t *testing.T) {
			_, err := BuildTree(points)
			if err == nil {
				t.Fatalf("BuildTree(%v) expected duplicate error, got nil", points)
			}
			if !errors.Is(err, ErrDuplicateMount) {
				t.Fatalf("BuildTree error %v does not wrap ErrDuplicateMount", err)
			}
			var dup *DuplicateMountError
			if !errors.As(err, &dup) {
				t.Fatalf("BuildTree error %T is not *DuplicateMountError", err)
			}
			if dup.Path != "/data" && dup.Path != "/mnt/x" {
				t.Fatalf("DuplicateMountError.Path = %q", dup.Path)
			}
		})
	}

	// Distinct but nested paths are not duplicates.
	tree, err := BuildTree([]MountPoint{
		{Path: "/data"},
		{Path: "/data/sub"},
		{Path: "/data2"},
	})
	if err != nil {
		t.Fatalf("nested distinct mounts rejected: %v", err)
	}
	if len(tree.Nodes) != 3 || len(tree.byPath) != 3 {
		t.Fatalf("tree has %d nodes / %d paths, want 3/3", len(tree.Nodes), len(tree.byPath))
	}
}

// TestTreeSlaveWithoutParent covers the "从属挂载无父挂载" boundary: a slave
// mount at a top-level path (or beneath a directory that is not itself a
// configured mount) has no ready parent mount and must be rejected by the
// standalone topology check.
func TestTreeSlaveWithoutParent(t *testing.T) {
	cases := []struct {
		name   string
		points []MountPoint
		path   string
	}{
		{
			name:   "top-level slave",
			points: []MountPoint{{Path: "/data", Propagation: Propagation{Mode: ModeSlave}}},
			path:   "/data",
		},
		{
			name: "deep slave without ancestor mount",
			points: []MountPoint{
				{Path: "/a/b/c", Propagation: Propagation{Mode: ModeSlave, Recursive: true}},
			},
			path: "/a/b/c",
		},
		{
			name: "slave among unrelated flat mounts",
			points: []MountPoint{
				{Path: "/proc", Propagation: Propagation{Mode: ModePrivate}},
				{Path: "/sys", Propagation: Propagation{Mode: ModeShared}},
				{Path: "/var/lib/x", Propagation: Propagation{Mode: ModeSlave}},
			},
			path: "/var/lib/x",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := ValidateMountPoints(tc.points)
			if err == nil {
				t.Fatalf("ValidateMountPoints expected slave-parent error, plan=%+v", plan.Order)
			}
			if !errors.Is(err, ErrSlaveWithoutParent) {
				t.Fatalf("error %v does not wrap ErrSlaveWithoutParent", err)
			}
			var slaveErr *SlaveParentError
			if !errors.As(err, &slaveErr) {
				t.Fatalf("error %T is not *SlaveParentError", err)
			}
			if slaveErr.Path != tc.path {
				t.Fatalf("SlaveParentError.Path = %q, want %q", slaveErr.Path, tc.path)
			}
		})
	}
}

// TestTreeSlaveWithConfiguredParent verifies the valid counterpart: a slave
// nested under a configured parent is accepted and ordered after it.
func TestTreeSlaveWithConfiguredParent(t *testing.T) {
	points := []MountPoint{
		{Path: "/data/sub", Propagation: Propagation{Mode: ModeSlave, Recursive: true}},
		{Path: "/data", Propagation: Propagation{Mode: ModeShared, Recursive: true}},
		{Path: "/data/sub/deep", Propagation: Propagation{Mode: ModePrivate}},
	}
	plan, err := ValidateMountPoints(points)
	if err != nil {
		t.Fatalf("expected valid topology, got error: %v", err)
	}
	got := pathsOf(plan.Order)
	want := []string{"/data", "/data/sub", "/data/sub/deep"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

// TestTreeRootAnchor verifies OCI/runc compatibility: when the synthetic
// root is anchored with the resolved rootfs propagation (runc defaults to
// recursive slave), top-level slave mounts are valid because the container
// root is prepared before the mount loop.
func TestTreeRootAnchor(t *testing.T) {
	points := []MountPoint{
		{Path: "/volume", Propagation: Propagation{Mode: ModeSlave, Recursive: true}},
		{Path: "/other", Propagation: Propagation{Mode: ModeShared}},
	}

	t.Run("default runc root anchor is rslave", func(t *testing.T) {
		tree, err := BuildTreeWithRoot(points, Propagation{Mode: ModeSlave, Recursive: true})
		if err != nil {
			t.Fatal(err)
		}
		plan, err := tree.Plan()
		if err != nil {
			t.Fatalf("anchored tree rejected: %v", err)
		}
		if len(plan.Order) != 2 {
			t.Fatalf("plan has %d nodes, want 2", len(plan.Order))
		}
	})

	t.Run("explicit private root anchor also ready", func(t *testing.T) {
		tree, err := BuildTreeWithRoot(points, Propagation{Mode: ModePrivate})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tree.Plan(); err != nil {
			t.Fatalf("private root anchor rejected slave child: %v", err)
		}
	})

	t.Run("unanchored root rejects top-level slave", func(t *testing.T) {
		tree, err := BuildTree(points)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tree.Plan()
		if !errors.Is(err, ErrSlaveWithoutParent) {
			t.Fatalf("expected ErrSlaveWithoutParent, got %v", err)
		}
	})
}

// TestTreeUnknownMode covers the "传播模式未知" boundary at tree level.
func TestTreeUnknownMode(t *testing.T) {
	_, err := BuildTree([]MountPoint{
		{Path: "/x", Propagation: Propagation{Mode: Mode(99)}},
	})
	if !errors.Is(err, ErrUnknownMode) {
		t.Fatalf("BuildTree error %v does not wrap ErrUnknownMode", err)
	}
}

// TestTopologicalOrderStable verifies parent-before-child ordering and stable
// sibling ordering independent of input order.
func TestTopologicalOrderStable(t *testing.T) {
	points := []MountPoint{
		{Path: "/z"},
		{Path: "/a/c", Propagation: Propagation{Mode: ModePrivate}},
		{Path: "/a", Propagation: Propagation{Mode: ModeShared}},
		{Path: "/a/b"},
		{Path: "/m"},
	}
	plan, err := ValidateMountPoints(points)
	if err != nil {
		t.Fatalf("ValidateMountPoints: %v", err)
	}
	got := pathsOf(plan.Order)
	// Siblings keep their original configuration order (/a/c is position 1,
	// /a/b is position 3); only parent-before-child is reordered.
	want := []string{"/z", "/a", "/a/c", "/a/b", "/m"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("order = %v\nwant  %v", got, want)
	}

	// Every parent precedes its children.
	pos := make(map[string]int, len(got))
	for i, p := range got {
		pos[p] = i
	}
	for _, node := range plan.Order {
		for _, anc := range node.Ancestors() {
			if pos[anc.Path] >= pos[node.Path] {
				t.Fatalf("ancestor %q not before %q (positions %d vs %d)",
					anc.Path, node.Path, pos[anc.Path], pos[node.Path])
			}
		}
	}
}

// TestOrderPaths is a smoke test for the convenience helper.
func TestOrderPaths(t *testing.T) {
	ordered, err := OrderPaths([]string{"/a/b/c", "/a/b", "/a"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/a", "/a/b", "/a/b/c"}
	if strings.Join(ordered, ",") != strings.Join(want, ",") {
		t.Fatalf("OrderPaths = %v, want %v", ordered, want)
	}
	if _, err := OrderPaths([]string{"/a", "/a"}); !errors.Is(err, ErrDuplicateMount) {
		t.Fatalf("OrderPaths duplicate error = %v, want ErrDuplicateMount", err)
	}
}

// buildLargeTree builds n mount points as a realistic nested tree: 100
// top-level directories each with 9 children (1000 total), with propagation
// attributes on most nodes and a recursive-slave root anchor (matching runc).
func buildLargeTree(n int) []MountPoint {
	points := make([]MountPoint, 0, n)
	const topCount = 100
	perTop := n / topCount
	modes := []Propagation{
		{Mode: ModeShared, Recursive: true},
		{Mode: ModePrivate},
		{Mode: ModeSlave},
		{Mode: ModeUnbindable},
		{},
	}
	for i := range topCount {
		top := fmt.Sprintf("/mnt/m%03d", i)
		points = append(points, MountPoint{Path: top, Propagation: modes[i%len(modes)]})
		for j := 0; j < perTop-1 && len(points) < n; j++ {
			child := fmt.Sprintf("%s/c%02d", top, j)
			points = append(points, MountPoint{
				Path:        child,
				Propagation: modes[(i+j+1)%len(modes)],
			})
		}
	}
	return points
}

// TestTopologyValidation1000 enforces the performance gate: topology
// validation of 1000 mount points must stay under 50 ms. The implementation
// is O(n) with a single map and linear path comparisons per node (the
// ancestor scan is O(n^2) in the generic builder... see benchmark); the
// threshold has large headroom.
func TestTopologyValidation1000(t *testing.T) {
	points := buildLargeTree(1000)
	if len(points) != 1000 {
		t.Fatalf("built %d points, want 1000", len(points))
	}
	root := Propagation{Mode: ModeSlave, Recursive: true}

	// Warm up (and correctness check).
	tree, err := BuildTreeWithRoot(points, root)
	if err != nil {
		t.Fatalf("BuildTreeWithRoot: %v", err)
	}
	plan, err := tree.Plan()
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Order) != 1000 {
		t.Fatalf("plan has %d nodes, want 1000", len(plan.Order))
	}

	const threshold = 50 * time.Millisecond
	var best time.Duration
	for range 5 {
		start := time.Now()
		tree, err := BuildTreeWithRoot(points, root)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tree.Plan(); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		if best == 0 || elapsed < best {
			best = elapsed
		}
		t.Logf("1000-mount topology validation: %v", elapsed)
	}
	if best > threshold {
		t.Fatalf("1000-mount topology validation took %v best, exceeds %v threshold", best, threshold)
	}
	t.Logf("best 1000-mount topology validation: %v (threshold %v)", best, threshold)
}

func BenchmarkTopologyValidate1000(b *testing.B) {
	points := buildLargeTree(1000)
	root := Propagation{Mode: ModeSlave, Recursive: true}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tree, err := BuildTreeWithRoot(points, root)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := tree.Plan(); err != nil {
			b.Fatal(err)
		}
	}
}

func pathsOf(nodes []*Node) []string {
	out := make([]string, len(nodes))
	for i, n := range nodes {
		out[i] = n.Path
	}
	return out
}
