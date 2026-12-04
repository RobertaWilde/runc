package specconv

import (
	"errors"
	"testing"

	"github.com/opencontainers/runc/libcontainer/mountprop"
	"github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

func TestParseMountOptionsPropagationModes(t *testing.T) {
	for _, mode := range mountprop.ModeNames() {
		t.Run(mode, func(t *testing.T) {
			m, err := parseMountOptions([]string{mode})
			if err != nil {
				t.Fatalf("parseMountOptions(%q) error: %v", mode, err)
			}
			want, err := mountprop.ParseMode(mode)
			if err != nil {
				t.Fatal(err)
			}
			got, err := mountprop.MergeFlags(m.PropagationFlags)
			if err != nil {
				t.Fatalf("MergeFlags(%#x) error: %v", m.PropagationFlags, err)
			}
			if got != want {
				t.Fatalf("propagation = %+v, want %+v (flags %#x)", got, want, m.PropagationFlags)
			}
			if len(m.Data) != 0 {
				t.Fatalf("propagation option %q must not become data, got Data=%q", mode, m.Data)
			}
		})
	}
}

// TestParseMountOptionsPropagationConflict verifies that illegal combinations
// of propagation modes are rejected while parsing OCI mount options.
func TestParseMountOptionsPropagationConflict(t *testing.T) {
	conflicts := [][]string{
		{"shared", "private"},
		{"rshared", "rslave"},
		{"slave", "unbindable"},
		{"ro", "nodev", "rprivate", "shared"},
	}
	for _, options := range conflicts {
		t.Run(joinTestOptions(options), func(t *testing.T) {
			m, err := parseMountOptions(options)
			if err == nil {
				t.Fatalf("parseMountOptions(%v) = %+v, expected conflict error", options, m)
			}
			if !errors.Is(err, mountprop.ErrConflictingModes) {
				t.Fatalf("parseMountOptions(%v) error %v does not wrap ErrConflictingModes", options, err)
			}
		})
	}

	// Redundant same-state modes (with/without the recursive prefix) merge.
	m, err := parseMountOptions([]string{"shared", "rshared"})
	if err != nil {
		t.Fatalf("redundant shared modes should merge: %v", err)
	}
	got, err := mountprop.MergeFlags(m.PropagationFlags)
	if err != nil {
		t.Fatal(err)
	}
	if want := (mountprop.Propagation{Mode: mountprop.ModeShared, Recursive: true}); got != want {
		t.Fatalf("merged propagation = %+v, want %+v", got, want)
	}
}

func TestCreateLibcontainerConfigPropagation(t *testing.T) {
	t.Run("unknown rootfsPropagation rejected", func(t *testing.T) {
		spec := Example()
		spec.Linux.RootfsPropagation = "rshared-ish"
		_, err := CreateLibcontainerConfig(&CreateOpts{Spec: spec})
		if !errors.Is(err, mountprop.ErrUnknownMode) {
			t.Fatalf("CreateLibcontainerConfig error = %v, want ErrUnknownMode", err)
		}
	})

	t.Run("valid rootfsPropagation mapped to flags", func(t *testing.T) {
		spec := Example()
		spec.Linux.RootfsPropagation = "rslave"
		config, err := CreateLibcontainerConfig(&CreateOpts{Spec: spec})
		if err != nil {
			t.Fatalf("CreateLibcontainerConfig: %v", err)
		}
		if want := unix.MS_SLAVE | unix.MS_REC; config.RootPropagation != want {
			t.Fatalf("RootPropagation = %#x, want %#x", config.RootPropagation, want)
		}
	})

	t.Run("conflicting per-mount propagation rejected at conversion", func(t *testing.T) {
		spec := Example()
		spec.Mounts = append(spec.Mounts, specs.Mount{
			Destination: "/data",
			Source:      "data",
			Type:        "bind",
			Options:     []string{"bind", "shared", "private"},
		})
		_, err := CreateLibcontainerConfig(&CreateOpts{Spec: spec})
		if !errors.Is(err, mountprop.ErrConflictingModes) {
			t.Fatalf("CreateLibcontainerConfig error = %v, want ErrConflictingModes", err)
		}
	})

	t.Run("nested slave topology converted and ordered by validator", func(t *testing.T) {
		spec := Example()
		spec.Mounts = append(spec.Mounts,
			specs.Mount{
				Destination: "/data/sub",
				Source:      "sub",
				Type:        "bind",
				Options:     []string{"bind", "rslave"},
			},
			specs.Mount{
				Destination: "/data",
				Source:      "data",
				Type:        "bind",
				Options:     []string{"bind", "rshared"},
			},
		)
		config, err := CreateLibcontainerConfig(&CreateOpts{Spec: spec})
		if err != nil {
			t.Fatalf("CreateLibcontainerConfig: %v", err)
		}
		ordered, err := mountprop.OrderConfigMounts(config.Mounts, config.RootPropagation)
		if err != nil {
			t.Fatalf("OrderConfigMounts: %v", err)
		}
		dataIdx, subIdx := -1, -1
		for i, m := range ordered {
			switch m.Destination {
			case "/data":
				dataIdx = i
			case "/data/sub":
				subIdx = i
			}
		}
		if dataIdx < 0 || subIdx < 0 || dataIdx >= subIdx {
			t.Fatalf("expected /data before /data/sub, got indices data=%d sub=%d; order=%v",
				dataIdx, subIdx, ordered)
		}
	})
}

func joinTestOptions(options []string) string {
	out := ""
	for i, o := range options {
		if i > 0 {
			out += "_"
		}
		out += o
	}
	return out
}
