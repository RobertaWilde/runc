package validate

import (
	"errors"
	"strings"
	"testing"

	"github.com/opencontainers/runc/libcontainer/configs"
	"github.com/opencontainers/runc/libcontainer/mountprop"
	"golang.org/x/sys/unix"
)

// TestValidateMountPropagationTopology exercises the four required boundary
// cases through the public Validate entry point used by runc create/run.
func TestValidateMountPropagationTopology(t *testing.T) {
	tests := []struct {
		name        string
		config      *configs.Config
		wantErrIs   error
		wantErrText string
	}{
		{
			name: "valid default config without propagation",
			config: &configs.Config{
				Rootfs: "/var",
				Mounts: []*configs.Mount{
					{Destination: "/proc"},
					{Destination: "/sys", PropagationFlags: []int{unix.MS_PRIVATE | unix.MS_REC}},
					{Destination: "/sys/fs/cgroup", PropagationFlags: []int{unix.MS_PRIVATE}},
				},
			},
		},
		{
			name: "top-level rslave is compatible with default root anchor",
			config: &configs.Config{
				Rootfs: "/var",
				Mounts: []*configs.Mount{
					{Destination: "/volume", PropagationFlags: []int{unix.MS_SLAVE | unix.MS_REC}},
				},
			},
		},
		{
			name: "nested slave with configured parent is valid",
			config: &configs.Config{
				Rootfs: "/var",
				Mounts: []*configs.Mount{
					{Destination: "/data/sub", PropagationFlags: []int{unix.MS_SLAVE}},
					{Destination: "/data", PropagationFlags: []int{unix.MS_SHARED | unix.MS_REC}},
				},
			},
		},
		{
			name: "shared and private mixed on one mount rejected",
			config: &configs.Config{
				Rootfs: "/var",
				Mounts: []*configs.Mount{
					{Destination: "/data", PropagationFlags: []int{unix.MS_SHARED, unix.MS_PRIVATE}},
				},
			},
			wantErrIs:   mountprop.ErrConflictingModes,
			wantErrText: "conflicting mount propagation modes",
		},
		{
			name: "duplicate mount points rejected",
			config: &configs.Config{
				Rootfs: "/var",
				Mounts: []*configs.Mount{
					{Destination: "/data", PropagationFlags: []int{unix.MS_SHARED}},
					{Destination: "/data/"},
				},
			},
			wantErrIs:   mountprop.ErrDuplicateMount,
			wantErrText: "duplicate mount point",
		},
		{
			name: "conflicting rootfs propagation rejected",
			config: &configs.Config{
				Rootfs:          "/var",
				RootPropagation: unix.MS_SHARED | unix.MS_PRIVATE,
				Namespaces:      configs.Namespaces{{Type: configs.NEWNS}},
			},
			wantErrIs:   mountprop.ErrConflictingModes,
			wantErrText: "invalid rootfs propagation",
		},
		{
			name: "relative destinations are normalized and accepted",
			config: &configs.Config{
				Rootfs: "/var",
				Mounts: []*configs.Mount{
					{Destination: "not/an/abs/path"},
					{Destination: "./rel/path"},
					{Destination: "../../path"},
					{Destination: "/abs/but/../unclean"},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(tc.config)
			if tc.wantErrIs == nil {
				if err != nil {
					t.Fatalf("Validate() unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() expected error wrapping %v, got nil", tc.wantErrIs)
			}
			if !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("Validate() error %v does not wrap %v", err, tc.wantErrIs)
			}
			if tc.wantErrText != "" && !strings.Contains(err.Error(), tc.wantErrText) {
				t.Fatalf("Validate() error %q does not contain %q", err.Error(), tc.wantErrText)
			}
		})
	}
}

// TestValidateSlaveWithoutParentTreeRule pins the strict tree semantics of
// mountprop when no ready root anchor is provided (the "从属挂载无父挂载"
// boundary). The runc validator anchors the real container root, so this
// rule is exercised through the package API directly.
func TestValidateSlaveWithoutParentTreeRule(t *testing.T) {
	_, err := mountprop.ValidateMountPoints([]mountprop.MountPoint{
		{Path: "/orphan-slave", Propagation: mountprop.Propagation{Mode: mountprop.ModeSlave}},
	})
	if !errors.Is(err, mountprop.ErrSlaveWithoutParent) {
		t.Fatalf("expected ErrSlaveWithoutParent, got %v", err)
	}
}

// TestValidateUnknownPropagationMode pins the unknown-mode boundary through
// the parser used by spec conversion.
func TestValidateUnknownPropagationMode(t *testing.T) {
	_, err := mountprop.ParseMode("rshared-typo")
	if !errors.Is(err, mountprop.ErrUnknownMode) {
		t.Fatalf("expected ErrUnknownMode, got %v", err)
	}
}
