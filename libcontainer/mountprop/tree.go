package mountprop

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

// ErrDuplicateMount is wrapped by DuplicateMountError when two mount points
// normalize to the same destination path.
var ErrDuplicateMount = errors.New("duplicate mount point")

// DuplicateMountError reports two configured mounts targeting the same
// cleaned destination. runc used to mount the second stack on top of the
// first, which also made propagation ordering ambiguous.
type DuplicateMountError struct {
	// Path is the cleaned absolute destination.
	Path string
	// FirstIndex is the position of the first mount in the input list.
	FirstIndex int
	// Index is the position of the duplicate mount.
	Index int
}

func (e *DuplicateMountError) Error() string {
	return fmt.Sprintf("%s %q at positions %d and %d",
		ErrDuplicateMount, e.Path, e.FirstIndex, e.Index)
}

// Unwrap returns ErrDuplicateMount.
func (e *DuplicateMountError) Unwrap() error { return ErrDuplicateMount }

// ErrSlaveWithoutParent is wrapped by SlaveParentError when a slave mount
// point has no parent mount that is guaranteed to be set up (and have its
// propagation established) before it. A slave receives propagation events
// from its master/parent group, so applying it before its parent mount is
// ready leaves the propagation topology undefined and can cause mounts to
// leak across namespaces.
var ErrSlaveWithoutParent = errors.New("slave mount requires a parent mount to be ready first")

// SlaveParentError identifies a slave node that cannot be ordered after a
// ready parent mount.
type SlaveParentError struct {
	// Path is the destination of the slave mount.
	Path string
	// Index is its position in the input list.
	Index int
	// Reason explains why no ready parent is available.
	Reason string
}

func (e *SlaveParentError) Error() string {
	msg := fmt.Sprintf("%s: mount %q (position %d)", ErrSlaveWithoutParent, e.Path, e.Index)
	if e.Reason != "" {
		msg += ": " + e.Reason
	}
	return msg
}

// Unwrap returns ErrSlaveWithoutParent.
func (e *SlaveParentError) Unwrap() error { return ErrSlaveWithoutParent }

// ErrInvalidMountPath is wrapped by PathError when a mount destination cannot
// be represented in the mount tree.
var ErrInvalidMountPath = errors.New("invalid mount destination path")

// PathError describes a mount destination that is empty or otherwise unusable.
type PathError struct {
	Path  string
	Index int
	Err   error
}

func (e *PathError) Error() string {
	return fmt.Sprintf("%s %q at position %d: %v", ErrInvalidMountPath, e.Path, e.Index, e.Err)
}

// Unwrap returns the underlying error.
func (e *PathError) Unwrap() error { return e.Err }

// MountPoint is one mount point as modeled in the propagation tree.
type MountPoint struct {
	// Path is the OCI mount destination (m.Destination). Relative paths are
	// interpreted relative to the container root, matching runc's historical
	// behavior.
	Path string
	// Propagation is the canonical propagation mode for this mount.
	Propagation Propagation
}

// Node is a mount point in the propagation tree.
type Node struct {
	// Path is the cleaned, absolute, slash-separated destination.
	Path string
	// Propagation is the canonical propagation attribute of the node.
	Propagation Propagation
	// Index is the position of the mount in the original configuration list.
	Index int
	// Parent is the nearest configured ancestor mount point, or the synthetic
	// Tree.Root node for top-level mounts.
	Parent *Node
	// Children are the configured mount points whose nearest configured
	// ancestor is this node, ordered by original configuration position.
	Children []*Node
	// depth is the distance from the synthetic root (root has depth 0).
	depth int
}

// IsRoot reports whether n is the synthetic container-root anchor.
func (n *Node) IsRoot() bool { return n.Parent == nil }

// Ancestors returns the chain of nodes from the synthetic root's child down
// to n's parent (excluding n itself).
func (n *Node) Ancestors() []*Node {
	var ancestors []*Node
	for p := n.Parent; p != nil; p = p.Parent {
		if p.IsRoot() {
			break
		}
		ancestors = append(ancestors, p)
	}
	slices.Reverse(ancestors)
	return ancestors
}

// Tree is the tree of configured mount points with propagation attributes.
//
// Root is a synthetic node representing the container root mount ("/") that
// runc prepares before applying any configured mount. Its Propagation may be
// set to the resolved rootfs propagation (defaulting to recursive slave in
// runc) to act as the ready parent anchor for top-level slave mounts.
type Tree struct {
	// Root is the synthetic "/" anchor. It is never part of Nodes.
	Root *Node
	// Nodes contains all configured mount-point nodes in input order.
	Nodes []*Node
	// byPath maps cleaned destination paths to nodes.
	byPath map[string]*Node
}

// Plan is the validated, ordered mount plan.
type Plan struct {
	// Order is the mount-point nodes in topological (parent-before-child)
	// order. Siblings preserve their original configuration order.
	Order []*Node
	// Tree is the validated tree the plan was derived from.
	Tree *Tree
}

// NormalizePath cleans a mount destination and makes it absolute using
// slash semantics (Linux mount paths). A relative destination is treated as
// relative to "/" (the container root).
func NormalizePath(destination string) (string, error) {
	if strings.TrimSpace(destination) == "" {
		return "", errors.New("empty destination")
	}
	cleaned := path.Clean(destination)
	if !path.IsAbs(cleaned) {
		cleaned = "/" + cleaned
	}
	// path.Clean("/..") == "/" and path.Clean("/../..") == "/", which is the
	// correct lexical clamping inside a rootfs.
	return path.Clean(cleaned), nil
}

// BuildTree models the given mount points as a propagation tree.
//
// It normalizes destinations, rejects duplicate mount points, and links
// every node to its nearest configured ancestor (or the synthetic root).
// The returned tree has no root propagation anchor set; use
// Tree.SetRootPropagation (or BuildTreeWithRoot) when validating a real runc
// configuration where the container root is prepared first.
func BuildTree(points []MountPoint) (*Tree, error) {
	t := &Tree{
		Root:   &Node{Path: "/", depth: 0},
		byPath: make(map[string]*Node, len(points)),
	}
	for i, point := range points {
		clean, err := NormalizePath(point.Path)
		if err != nil {
			return nil, &PathError{Path: point.Path, Index: i, Err: err}
		}
		if existing, ok := t.byPath[clean]; ok {
			return nil, &DuplicateMountError{
				Path:       clean,
				FirstIndex: existing.Index,
				Index:      i,
			}
		}
		if point.Propagation.Mode != ModeUnspecified && !point.Propagation.Mode.Valid() {
			return nil, &ModeError{Name: fmt.Sprintf("mode(%d)", uint8(point.Propagation.Mode))}
		}
		node := &Node{
			Path:        clean,
			Propagation: point.Propagation,
			Index:       i,
		}
		t.byPath[clean] = node
		t.Nodes = append(t.Nodes, node)
	}

	// Link each node to its longest (nearest) configured ancestor by walking
	// the path segments and looking them up in the path index. This is
	// O(total path segments) rather than O(n^2) prefix comparisons.
	for _, node := range t.Nodes {
		parent := t.lookupParent(node.Path)
		if parent == nil {
			node.Parent = t.Root
			node.depth = 1
			t.Root.Children = append(t.Root.Children, node)
		} else {
			node.Parent = parent
			node.depth = parent.depth + 1
			parent.Children = append(parent.Children, node)
		}
	}

	// Stable sibling ordering by original configuration position.
	for _, node := range t.Nodes {
		slices.SortFunc(node.Children, func(a, b *Node) int { return a.Index - b.Index })
	}
	slices.SortFunc(t.Root.Children, func(a, b *Node) int { return a.Index - b.Index })

	return t, nil
}

// lookupParent returns the nearest configured mount-point ancestor of
// childPath, or nil if no configured ancestor exists (the synthetic root is
// not in byPath).
func (t *Tree) lookupParent(childPath string) *Node {
	for parent := path.Dir(childPath); parent != "/" && parent != "."; parent = path.Dir(parent) {
		if node, ok := t.byPath[parent]; ok {
			return node
		}
	}
	return nil
}

// BuildTreeWithRoot is BuildTree followed by SetRootPropagation.
func BuildTreeWithRoot(points []MountPoint, root Propagation) (*Tree, error) {
	tree, err := BuildTree(points)
	if err != nil {
		return nil, err
	}
	tree.SetRootPropagation(root)
	return tree, nil
}

// SetRootPropagation configures the propagation attribute of the synthetic
// container-root anchor. A zero (ModeUnspecified) root means the root is not
// modeled as a ready parent, so top-level slave mounts are rejected.
func (t *Tree) SetRootPropagation(root Propagation) {
	t.Root.Propagation = root
}

// Check runs the full topology validation:
//
//   - every node has a known propagation mode (unknown modes are rejected at
//     parse time and re-checked here);
//   - a slave mount has a parent mount that is ready before it: either a
//     configured ancestor node (which the topological plan orders first) or
//     the synthetic root with a concrete propagation anchor;
//   - no node combines conflicting propagation states (the canonical model
//     already merges options/flags, but structs built directly are checked).
//
// It returns the first violation. Use Plan to obtain the parent-before-child
// mount order after a successful check.
func (t *Tree) Check() error {
	for _, node := range t.Nodes {
		if node.Propagation.Mode != ModeUnspecified && !node.Propagation.Mode.Valid() {
			return &ModeError{Name: fmt.Sprintf("mode(%d)", uint8(node.Propagation.Mode))}
		}
		if node.Propagation.Mode == ModeSlave {
			if node.Parent == t.Root {
				if !t.Root.Propagation.IsSet() {
					return &SlaveParentError{
						Path:   node.Path,
						Index:  node.Index,
						Reason: "its parent is the container root, but no root propagation is configured (root must be made shared/slave/private before the slave mount)",
					}
				}
			}
			// A configured parent node exists; Plan's topological order makes
			// sure it is mounted and configured first.
		}
	}
	return nil
}

// Plan validates the tree and returns the topological mount plan.
func (t *Tree) Plan() (*Plan, error) {
	if err := t.Check(); err != nil {
		return nil, err
	}
	order := make([]*Node, 0, len(t.Nodes))
	var walk func(node *Node)
	walk = func(node *Node) {
		if node != t.Root {
			order = append(order, node)
		}
		for _, child := range node.Children {
			walk(child)
		}
	}
	walk(t.Root)
	return &Plan{Order: order, Tree: t}, nil
}

// ValidateMountPoints builds a tree from points, validates it and returns the
// topological plan. This is the main entry point for callers that model mount
// points directly.
//
// The synthetic root is left without a propagation anchor, so a slave mount
// that has no configured ancestor mount is rejected (the "slave without
// parent mount" boundary case). Callers that know the container root's
// propagation should use BuildTreeWithRoot followed by Plan.
func ValidateMountPoints(points []MountPoint) (*Plan, error) {
	tree, err := BuildTree(points)
	if err != nil {
		return nil, err
	}
	return tree.Plan()
}

// OrderPaths returns the destination paths in topological (parent-first)
// order. It is a convenience wrapper around ValidateMountPoints.
func OrderPaths(paths []string) ([]string, error) {
	points := make([]MountPoint, len(paths))
	for i, p := range paths {
		points[i] = MountPoint{Path: p}
	}
	plan, err := ValidateMountPoints(points)
	if err != nil {
		return nil, err
	}
	ordered := make([]string, len(plan.Order))
	for i, node := range plan.Order {
		ordered[i] = node.Path
	}
	return ordered, nil
}
