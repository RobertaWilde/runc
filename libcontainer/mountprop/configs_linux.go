//go:build linux

package mountprop

import (
	"fmt"

	"github.com/opencontainers/runc/libcontainer/configs"
)

// PointsFromConfig converts runc's internal mount configuration into tree
// mount points, canonicalizing each mount's propagation flags and rejecting
// illegal combinations.
func PointsFromConfig(mounts []*configs.Mount) ([]MountPoint, error) {
	points := make([]MountPoint, 0, len(mounts))
	for i, mount := range mounts {
		if mount == nil {
			return nil, fmt.Errorf("mount at position %d is nil", i)
		}
		propagation, err := MergeFlags(mount.PropagationFlags)
		if err != nil {
			return nil, fmt.Errorf("mount %q: %w", mount.Destination, err)
		}
		points = append(points, MountPoint{
			Path:        mount.Destination,
			Propagation: propagation,
		})
	}
	return points, nil
}

// ValidateConfig builds the propagation tree for a runc configuration,
// anchors its synthetic root with the resolved rootfs propagation (zero
// means runc's default recursive slave), runs the topology checks and
// returns the parent-before-child mount plan.
//
// This is the validation entry point used by config validation and by the
// mount setup path immediately before mounting.
func ValidateConfig(mounts []*configs.Mount, rootPropagation int) (*Plan, error) {
	points, err := PointsFromConfig(mounts)
	if err != nil {
		return nil, err
	}
	root, err := RootAnchorPropagation(rootPropagation)
	if err != nil {
		return nil, fmt.Errorf("invalid rootfs propagation: %w", err)
	}
	tree, err := BuildTreeWithRoot(points, root)
	if err != nil {
		return nil, err
	}
	return tree.Plan()
}

// OrderConfigMounts returns the configured mounts reordered so that every
// parent mount point is mounted before its children. The returned slice is a
// new slice of the same *configs.Mount pointers; the input slice is not
// modified. On validation failure the original configuration is returned
// together with the error so callers can keep their error handling simple.
func OrderConfigMounts(mounts []*configs.Mount, rootPropagation int) ([]*configs.Mount, error) {
	plan, err := ValidateConfig(mounts, rootPropagation)
	if err != nil {
		return mounts, err
	}
	ordered := make([]*configs.Mount, 0, len(mounts))
	for _, node := range plan.Order {
		ordered = append(ordered, mounts[node.Index])
	}
	return ordered, nil
}
