package libcontainer

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"

	"github.com/opencontainers/cgroups"
	"github.com/opencontainers/runc/libcontainer/configs"
	"github.com/opencontainers/runc/libcontainer/system"
)

type fakeCleanupManager struct {
	cgroups.Manager

	exists       bool
	path         string
	destroyCalls int32
	destroyFn    func(call int) error
	pids         []int
	allPidsErr   error
	freezeErr    error
}

func (m *fakeCleanupManager) Exists() bool { return m.exists }

func (m *fakeCleanupManager) Path(string) string {
	if m.path != "" {
		return m.path
	}
	return "/fake/container/cgroup"
}

func (m *fakeCleanupManager) Destroy() error {
	call := int(atomic.AddInt32(&m.destroyCalls, 1)) - 1
	if m.destroyFn != nil {
		return m.destroyFn(call)
	}
	m.exists = false
	return nil
}

func (m *fakeCleanupManager) GetAllPids() ([]int, error) {
	return m.pids, m.allPidsErr
}

func (m *fakeCleanupManager) Freeze(cgroups.FreezerState) error {
	return m.freezeErr
}

func setCleanupTestTimings(t *testing.T, delays []time.Duration, interval, timeout time.Duration) {
	t.Helper()
	oldDelays := cleanupRetryDelays
	oldInterval := cleanupDrainInterval
	oldTimeout := cleanupDrainTimeout
	oldSleep := cleanupSleep

	cleanupRetryDelays = delays
	cleanupDrainInterval = interval
	cleanupDrainTimeout = timeout
	cleanupSleep = func(time.Duration) {}

	t.Cleanup(func() {
		cleanupRetryDelays = oldDelays
		cleanupDrainInterval = oldInterval
		cleanupDrainTimeout = oldTimeout
		cleanupSleep = oldSleep
	})
}

func TestRemoveContainerCgroupRetriesUntilGone(t *testing.T) {
	setCleanupTestTimings(t, []time.Duration{time.Millisecond, time.Millisecond}, time.Millisecond, time.Millisecond)

	manager := &fakeCleanupManager{exists: true}
	manager.destroyFn = func(call int) error {
		if call < 2 {
			return unix.EBUSY
		}
		manager.exists = false
		return nil
	}
	container := &Container{cgroupManager: manager}

	if err := removeContainerCgroup(container); err != nil {
		t.Fatalf("removeContainerCgroup returned error: %v", err)
	}
	if got := atomic.LoadInt32(&manager.destroyCalls); got != 3 {
		t.Fatalf("Destroy calls = %d, want 3", got)
	}
}

func TestCleanupContainerResourcesFailureIsReportedAndStateKept(t *testing.T) {
	setCleanupTestTimings(t, nil, time.Millisecond, time.Millisecond)

	stateDir := t.TempDir()
	rootfs := t.TempDir()
	manager := &fakeCleanupManager{
		exists:    true,
		destroyFn: func(int) error { return errors.New("rmdir: permission denied") },
	}
	container := &Container{
		id:            "cleanup-failure",
		stateDir:      stateDir,
		config:        &configs.Config{Rootfs: rootfs},
		cgroupManager: manager,
	}

	err := cleanupContainerResources(container)
	if err == nil {
		t.Fatal("cleanupContainerResources succeeded, want aggregated failure")
	}
	if !strings.Contains(err.Error(), "remove container cgroup") ||
		!strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("error %q does not identify cgroup cleanup failure", err.Error())
	}

	err = destroy(container)
	if err == nil {
		t.Fatal("destroy succeeded despite cgroup cleanup failure")
	}
	if !strings.Contains(err.Error(), "clean up container") {
		t.Fatalf("destroy error %q lacks cleanup context", err.Error())
	}
	if _, statErr := os.Stat(stateDir); statErr != nil {
		t.Fatalf("state directory removed after failed cleanup: %v", statErr)
	}
}

func TestKillContainerCgroupProcessesReportsUndrainedPids(t *testing.T) {
	setCleanupTestTimings(t, []time.Duration{time.Millisecond}, time.Millisecond, 2*time.Millisecond)

	manager := &fakeCleanupManager{
		exists: true,
		pids:   []int{999999},
	}
	container := &Container{cgroupManager: manager}

	err := killContainerCgroupProcesses(container)
	if err == nil {
		t.Fatal("killContainerCgroupProcesses succeeded with a non-empty cgroup")
	}
	if !strings.Contains(err.Error(), "still contains") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReapChildZombies(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start victim: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() { _ = cmd.Wait() })

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		stat, err := system.Stat(pid)
		if err != nil {
			break
		}
		if stat.State == system.Zombie {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	reapChildZombies()
	if _, err := system.Stat(pid); err == nil {
		t.Fatalf("zombie child pid %d was not reaped", pid)
	}
}

func TestPathIsWithin(t *testing.T) {
	root := filepath.Clean("/var/lib/runc/rootfs")
	cases := []struct {
		path string
		want bool
	}{
		{root, true},
		{filepath.Join(root, "proc"), true},
		{root + "-other/proc", false},
		{"/proc", false},
	}
	for _, tc := range cases {
		if got := pathIsWithin(tc.path, root); got != tc.want {
			t.Errorf("pathIsWithin(%q, %q) = %v, want %v", tc.path, root, got, tc.want)
		}
	}
}

func TestUnmountMountsBelowAndVerify(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount/unmount test requires root")
	}

	rootfs := t.TempDir()
	target := filepath.Join(rootfs, "mnt")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", target, "tmpfs", 0, "size=1m"); err != nil {
		t.Skipf("mount tmpfs at %s: %v", target, err)
	}
	t.Cleanup(func() { _ = unix.Unmount(target, unix.MNT_DETACH) })

	mounted, err := mountinfo.Mounted(target)
	if err != nil {
		t.Fatalf("check mount: %v", err)
	}
	if !mounted {
		t.Fatal("test mount was not mounted")
	}

	if err := unmountMountsBelow(rootfs); err != nil {
		t.Fatalf("unmountMountsBelow: %v", err)
	}
	mounted, err = mountinfo.Mounted(target)
	if err != nil {
		t.Fatalf("check unmounted mount: %v", err)
	}
	if mounted {
		t.Fatal("mount target remains after cleanup")
	}

	if err := unix.Mount("tmpfs", target, "tmpfs", 0, "size=1m"); err != nil {
		t.Fatalf("remount for verification: %v", err)
	}
	container := &Container{
		stateDir: t.TempDir(),
		config:   &configs.Config{Rootfs: rootfs},
	}
	err = verifyContainerMountCleanup(container)
	if err == nil || !strings.Contains(err.Error(), "residual mount") {
		t.Fatalf("verifyContainerMountCleanup error = %v, want residual mount error", err)
	}
}
