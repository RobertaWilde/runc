//go:build linux

package mountprop

import (
	"errors"
	"testing"

	"github.com/opencontainers/runc/libcontainer/configs"
	"golang.org/x/sys/unix"
)

func TestMergeFlagsTable(t *testing.T) {
	tests := []struct {
		name    string
		flags   []int
		want    Propagation
		wantErr error
	}{
		{name: "empty", flags: nil, want: Propagation{}},
		{name: "rprivate single entry", flags: []int{unix.MS_PRIVATE | unix.MS_REC}, want: Propagation{Mode: ModePrivate, Recursive: true}},
		{name: "rslave", flags: []int{unix.MS_SLAVE | unix.MS_REC}, want: Propagation{Mode: ModeSlave, Recursive: true}},
		{name: "rshared", flags: []int{unix.MS_SHARED | unix.MS_REC}, want: Propagation{Mode: ModeShared, Recursive: true}},
		{name: "runbindable", flags: []int{unix.MS_UNBINDABLE | unix.MS_REC}, want: Propagation{Mode: ModeUnbindable, Recursive: true}},
		{name: "same state split entries merge rec", flags: []int{unix.MS_PRIVATE, unix.MS_PRIVATE | unix.MS_REC}, want: Propagation{Mode: ModePrivate, Recursive: true}},
		{name: "shared then private conflict", flags: []int{unix.MS_SHARED, unix.MS_PRIVATE}, wantErr: ErrConflictingModes},
		{name: "private then slave conflict", flags: []int{unix.MS_PRIVATE, unix.MS_SLAVE}, wantErr: ErrConflictingModes},
		{name: "combined state bits in one value", flags: []int{unix.MS_SHARED | unix.MS_PRIVATE}, wantErr: ErrConflictingModes},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MergeFlags(tc.flags)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("MergeFlags(%#x) error = %v, want wrapping %v", tc.flags, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("MergeFlags(%#x) unexpected error: %v", tc.flags, err)
			}
			if got != tc.want {
				t.Fatalf("MergeFlags(%#x) = %+v, want %+v", tc.flags, got, tc.want)
			}
		})
	}
}

func TestValidateConfigBoundaries(t *testing.T) {
	t.Run("conflicting shared/private rejected", func(t *testing.T) {
		mounts := []*configs.Mount{
			{Destination: "/data", PropagationFlags: []int{unix.MS_SHARED, unix.MS_PRIVATE}},
		}
		_, err := ValidateConfig(mounts, 0)
		if !errors.Is(err, ErrConflictingModes) {
			t.Fatalf("ValidateConfig error = %v, want ErrConflictingModes", err)
		}
	})

	t.Run("duplicate mount points rejected", func(t *testing.T) {
		mounts := []*configs.Mount{
			{Destination: "/data", PropagationFlags: []int{unix.MS_SHARED}},
			{Destination: "/data/"},
		}
		_, err := ValidateConfig(mounts, 0)
		if !errors.Is(err, ErrDuplicateMount) {
			t.Fatalf("ValidateConfig error = %v, want ErrDuplicateMount", err)
		}
	})

	t.Run("unknown mode cannot be encoded in flags", func(t *testing.T) {
		// A Mode value out of range is only reachable through the model API;
		// Verify the parser boundary directly.
		if _, err := ParseMode("not-a-mode"); !errors.Is(err, ErrUnknownMode) {
			t.Fatalf("ParseMode error = %v, want ErrUnknownMode", err)
		}
	})

	t.Run("top-level rslave compatible with default root anchor", func(t *testing.T) {
		mounts := []*configs.Mount{
			{Destination: "/volume", PropagationFlags: []int{unix.MS_SLAVE | unix.MS_REC}},
		}
		plan, err := ValidateConfig(mounts, 0)
		if err != nil {
			t.Fatalf("ValidateConfig unexpected error: %v", err)
		}
		if len(plan.Order) != 1 || plan.Order[0].Path != "/volume" {
			t.Fatalf("unexpected plan: %+v", plan.Order)
		}
	})

	t.Run("explicit conflicting root propagation rejected", func(t *testing.T) {
		_, err := ValidateConfig(nil, unix.MS_SHARED|unix.MS_PRIVATE)
		if !errors.Is(err, ErrConflictingModes) {
			t.Fatalf("ValidateConfig root error = %v, want ErrConflictingModes", err)
		}
	})

	t.Run("nil mount rejected", func(t *testing.T) {
		_, err := ValidateConfig([]*configs.Mount{nil}, 0)
		if err == nil {
			t.Fatal("expected error for nil mount")
		}
	})
}

func TestOrderConfigMounts(t *testing.T) {
	parent := &configs.Mount{Destination: "/data", PropagationFlags: []int{unix.MS_SHARED | unix.MS_REC}}
	child := &configs.Mount{Destination: "/data/sub", PropagationFlags: []int{unix.MS_SLAVE}}
	grandchild := &configs.Mount{Destination: "/data/sub/deep"}
	mounts := []*configs.Mount{grandchild, child, parent}

	ordered, err := OrderConfigMounts(mounts, 0)
	if err != nil {
		t.Fatalf("OrderConfigMounts: %v", err)
	}
	if len(ordered) != 3 {
		t.Fatalf("ordered has %d mounts, want 3", len(ordered))
	}
	want := []string{"/data", "/data/sub", "/data/sub/deep"}
	for i, m := range ordered {
		if m.Destination != want[i] {
			t.Fatalf("ordered[%d] = %q, want %q (full order: %v)", i, m.Destination, want[i], destinations(ordered))
		}
	}
	// Input slice is untouched.
	if mounts[0].Destination != "/data/sub/deep" {
		t.Fatalf("input slice was reordered: %v", destinations(mounts))
	}

	// On error the original slice is returned alongside the error.
	bad := []*configs.Mount{{Destination: "/a"}, {Destination: "/a"}}
	returned, err := OrderConfigMounts(bad, 0)
	if !errors.Is(err, ErrDuplicateMount) {
		t.Fatalf("OrderConfigMounts error = %v, want ErrDuplicateMount", err)
	}
	if len(returned) != 2 || returned[0] != bad[0] {
		t.Fatal("OrderConfigMounts did not return original slice on error")
	}
}

// TestValidateConfigRuncLikeTree models the mount set produced by a typical
// `runc spec`/containerd configuration, including nested cgroup/sys mounts
// with recursive-private propagation, to guard OCI compatibility.
func TestValidateConfigRuncLikeTree(t *testing.T) {
	mounts := []*configs.Mount{
		{Destination: "/proc", Flags: unix.MS_NOEXEC | unix.MS_NOSUID | unix.MS_NODEV},
		{Destination: "/dev", Flags: unix.MS_NOEXEC | unix.MS_NOSUID | unix.MS_NODEV},
		{Destination: "/dev/pts"},
		{Destination: "/dev/shm", Device: "tmpfs"},
		{Destination: "/sys", Flags: unix.MS_RDONLY | unix.MS_NOEXEC | unix.MS_NOSUID | unix.MS_NODEV, PropagationFlags: []int{unix.MS_PRIVATE | unix.MS_REC}},
		{Destination: "/sys/fs/cgroup", Device: "cgroup2", PropagationFlags: []int{unix.MS_PRIVATE}},
		{Destination: "/etc/hosts", Device: "bind", Flags: unix.MS_BIND},
		{Destination: "/etc/hostname", Device: "bind", Flags: unix.MS_BIND},
		{Destination: "/etc/resolv.conf", Device: "bind", Flags: unix.MS_BIND},
	}
	plan, err := ValidateConfig(mounts, unix.MS_SLAVE|unix.MS_REC)
	if err != nil {
		t.Fatalf("runc-like tree rejected: %v", err)
	}
	pos := map[string]int{}
	for i, n := range plan.Order {
		pos[n.Path] = i
	}
	if pos["/sys"] >= pos["/sys/fs/cgroup"] {
		t.Fatalf("/sys must precede /sys/fs/cgroup: %v", pos)
	}
	if len(plan.Order) != len(mounts) {
		t.Fatalf("plan has %d nodes for %d mounts", len(plan.Order), len(mounts))
	}
}

func destinations(mounts []*configs.Mount) []string {
	out := make([]string, len(mounts))
	for i, m := range mounts {
		out[i] = m.Destination
	}
	return out
}
