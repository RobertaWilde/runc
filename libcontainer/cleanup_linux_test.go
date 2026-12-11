package libcontainer

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/moby/sys/mountinfo"

	"github.com/opencontainers/runc/libcontainer/configs"
)

func TestUnmountIfMountedMissingPath(t *testing.T) {
	// A path that does not exist is already in the desired end state, so this
	// must succeed and be safe to call repeatedly.
	target := filepath.Join(t.TempDir(), "does-not-exist")
	for range 3 {
		if err := unmountIfMounted(target); err != nil {
			t.Fatalf("unmountIfMounted(%q) = %v, want nil", target, err)
		}
	}
}

func TestUnmountIfMountedPlainDirectory(t *testing.T) {
	// An ordinary directory is not a mount point, so nothing should be unmounted
	// and the directory must still exist afterwards.
	target := filepath.Join(t.TempDir(), "plain")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unmountIfMounted(target); err != nil {
		t.Fatalf("unmountIfMounted(%q) = %v, want nil", target, err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("plain directory was removed: %v", err)
	}
}

func TestCleanupRootfsMountPrivateNamespaceSkipped(t *testing.T) {
	// With a private mount namespace the kernel handles teardown, so the
	// cleanup helper must not even look at the rootfs path (an empty/garbage
	// path would otherwise error).
	c := &Container{
		config: &configs.Config{
			Rootfs:     "",
			Namespaces: configs.Namespaces{{Type: configs.NEWNS}},
		},
	}
	if err := cleanupRootfsMount(c); err != nil {
		t.Fatalf("cleanupRootfsMount() = %v, want nil for private mount namespace", err)
	}
}

func TestCleanupRootfsMountHostNamespaceIdempotent(t *testing.T) {
	// No NEWNS entry means the container shares the host mount namespace. A
	// missing rootfs must still be reported as cleaned up, and the call must be
	// repeatable after a partial failure.
	rootfs := filepath.Join(t.TempDir(), "rootfs")
	c := &Container{
		config: &configs.Config{
			Rootfs:     rootfs,
			Namespaces: configs.Namespaces{},
		},
	}
	for range 3 {
		if err := cleanupRootfsMount(c); err != nil {
			t.Fatalf("cleanupRootfsMount() = %v, want nil for missing rootfs", err)
		}
	}
}

func TestDestroyRemovesStateDirAndMarksStopped(t *testing.T) {
	stateDir := t.TempDir()
	c := &Container{
		stateDir: stateDir,
		config: &configs.Config{
			Rootfs:     filepath.Join(t.TempDir(), "missing-rootfs"),
			Namespaces: configs.Namespaces{},
		},
	}

	c.state = &runningState{c: c}

	if err := destroy(c); err != nil {
		t.Fatalf("destroy() = %v, want nil", err)
	}

	if _, ok := c.state.(*stoppedState); !ok {
		t.Fatalf("state = %T, want *stoppedState", c.state)
	}
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state dir still exists after destroy: %v", err)
	}
	if c.initProcess != nil {
		t.Fatalf("initProcess = %v, want nil", c.initProcess)
	}
}

func TestDestroyFailureKeepsConsistentStateAndRetries(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("read-only permissions do not block removal when running as root")
	}

	parent := t.TempDir()
	stateDir := filepath.Join(parent, "state")
	if err := os.Mkdir(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Put a file inside and make the state directory read-only so that
	// os.RemoveAll fails while the mount cleanup (which runs first) still
	// succeeds against the missing rootfs.
	if err := os.WriteFile(filepath.Join(stateDir, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stateDir, 0o700) })

	c := &Container{
		stateDir: stateDir,
		config: &configs.Config{
			Rootfs:     filepath.Join(t.TempDir(), "missing-rootfs"),
			Namespaces: configs.Namespaces{},
		},
	}
	previous := &runningState{c: c}
	c.state = previous

	err := destroy(c)
	if err == nil {
		t.Fatal("destroy() = nil, want an error because state dir removal fails")
	}

	// The in-memory state must reflect reality: the directory still exists,
	// so the container must not be reported as stopped.
	if c.state != previous {
		t.Fatalf("state changed to %T on failure, want the previous state retained", c.state)
	}
	if _, statErr := os.Stat(stateDir); statErr != nil {
		t.Fatalf("state dir unexpectedly removed: %v", statErr)
	}

	// Restore write permission and retry; destroy is idempotent and must now
	// converge to a fully removed, stopped container.
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := destroy(c); err != nil {
		t.Fatalf("retry destroy() = %v, want nil", err)
	}
	if _, ok := c.state.(*stoppedState); !ok {
		t.Fatalf("state = %T after retry, want *stoppedState", c.state)
	}
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state dir still exists after retry: %v", err)
	}
}

func TestIsPathWithin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		child  string
		target string
		want   bool
	}{
		{name: "same", child: "/a/b", target: "/a/b", want: true},
		{name: "nested", child: "/a/b/proc", target: "/a/b", want: true},
		{name: "sibling prefix", child: "/a/busy", target: "/a/b", want: false},
		{name: "outside", child: "/x/y", target: "/a/b", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPathWithin(tc.child, tc.target); got != tc.want {
				t.Fatalf("isPathWithin(%q, %q) = %v, want %v", tc.child, tc.target, got, tc.want)
			}
		})
	}
}

func TestMountDepth(t *testing.T) {
	for _, tc := range []struct {
		path string
		want int
	}{
		{path: "/", want: 2},
		{path: "/rootfs", want: 2},
		{path: "/rootfs/proc", want: 3},
		{path: "/rootfs/sys/fs/cgroup", want: 5},
	} {
		if got := mountDepth(tc.path); got != tc.want {
			t.Errorf("mountDepth(%q) = %d, want %d", tc.path, got, tc.want)
		}
	}
}

func TestUnmountOrderingDeepestFirst(t *testing.T) {
	mounts := []*mountinfo.Info{
		{Mountpoint: "/rootfs"},
		{Mountpoint: "/rootfs/proc"},
		{Mountpoint: "/rootfs/sys"},
		{Mountpoint: "/rootfs/sys/fs/cgroup"},
	}
	sort.SliceStable(mounts, func(i, j int) bool {
		return mountDepth(mounts[i].Mountpoint) > mountDepth(mounts[j].Mountpoint)
	})

	got := []string{
		mounts[0].Mountpoint,
		mounts[1].Mountpoint,
		mounts[2].Mountpoint,
		mounts[3].Mountpoint,
	}
	// Same-depth entries keep their relative order, but every child must come
	// before its parent.
	wantPrefix := []string{"/rootfs/sys/fs/cgroup"}
	if got[0] != wantPrefix[0] {
		t.Fatalf("first unmount = %q, want %q", got[0], wantPrefix[0])
	}
	if got[3] != "/rootfs" {
		t.Fatalf("last unmount = %q, want %q", got[3], "/rootfs")
	}
}
