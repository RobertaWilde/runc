package libcontainer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/moby/sys/mountinfo"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/opencontainers/cgroups"
	"github.com/opencontainers/runc/libcontainer/configs"
	"github.com/opencontainers/runc/libcontainer/intelrdt"
	"github.com/opencontainers/runc/libcontainer/system"
)

var (
	// cleanupDrainInterval controls how often the cleanup waits for the
	// cgroup process list to become empty.
	cleanupDrainInterval = 25 * time.Millisecond
	cleanupDrainTimeout  = 5 * time.Second

	// cleanupRetryDelays is the backoff used between compensating cleanup
	// attempts. The cgroup package already retries short-lived EBUSY
	// conditions internally; these retries cover process and zombie
	// reaping races after that first removal attempt.
	cleanupRetryDelays = []time.Duration{
		50 * time.Millisecond,
		100 * time.Millisecond,
		200 * time.Millisecond,
		400 * time.Millisecond,
		800 * time.Millisecond,
	}

	cleanupSleep = time.Sleep
)

// cleanupContainerResources performs the complete best-effort cleanup of a
// stopped container. Every stage is attempted even if an earlier stage fails,
// and all failures are joined so callers can report them instead of silently
// leaving processes, mounts, or cgroups behind.
func cleanupContainerResources(c *Container) error {
	var errs []error

	if err := reapContainerInit(c); err != nil {
		errs = append(errs, fmt.Errorf("reap container init: %w", err))
	}
	if err := killContainerCgroupProcesses(c); err != nil {
		errs = append(errs, fmt.Errorf("kill remaining container processes: %w", err))
	}
	if err := removeContainerCgroup(c); err != nil {
		errs = append(errs, fmt.Errorf("remove container cgroup: %w", err))
	}
	if c.intelRdtManager != nil {
		if err := removeIntelRdtGroup(c.intelRdtManager); err != nil {
			errs = append(errs, fmt.Errorf("remove Intel RDT group: %w", err))
		}
	}
	if err := cleanupContainerMounts(c); err != nil {
		errs = append(errs, fmt.Errorf("unmount container mounts: %w", err))
	}
	if err := verifyContainerMountCleanup(c); err != nil {
		errs = append(errs, fmt.Errorf("verify mount cleanup: %w", err))
	}

	return errors.Join(errs...)
}

// reapContainerInit reaps the init process when this runc process is its
// parent. For containers loaded from state.json by a separate runc delete
// invocation, the init is a non-child process and can only be signalled and
// observed; its parent is responsible for reaping it.
func reapContainerInit(c *Container) error {
	process := c.initProcess
	if process == nil {
		return nil
	}
	pid := process.pid()
	if pid <= 0 {
		return nil
	}

	stat, err := system.Stat(pid)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect init process %d: %w", pid, err)
	}
	if c.initProcessStartTime != 0 && stat.StartTime != c.initProcessStartTime {
		// The PID was reused by an unrelated process.
		return nil
	}

	reapChildZombies()

	if stat.State == system.Zombie || stat.State == system.Dead {
		if _, ok := process.(*nonChildProcess); ok {
			return waitForProcessGone(pid, c.initProcessStartTime)
		}
		if _, err := process.wait(); err != nil {
			if err := ignoreTerminateErrors(err); err != nil {
				return fmt.Errorf("wait for init %d: %w", pid, err)
			}
		}
		return nil
	}

	// State transitions normally kill the init before destroy(). This is a
	// compensation path for callers that reached destruction after a failed
	// or timed-out force kill.
	if err := ignoreTerminateErrors(process.terminate()); err != nil {
		return fmt.Errorf("terminate init %d: %w", pid, err)
	}
	if _, ok := process.(*nonChildProcess); ok {
		return waitForProcessGone(pid, c.initProcessStartTime)
	}
	return nil
}

// reapChildZombies reaps any exited children of the current runc process.
// This is important for the foreground run path where the signal handler may
// have already consumed SIGCHLD events but a final wait4(-1) drains races.
func reapChildZombies() {
	var status unix.WaitStatus
	for {
		pid, err := unix.Wait4(-1, &status, unix.WNOHANG, nil)
		if err != nil || pid <= 0 {
			return
		}
	}
}

func waitForProcessGone(pid int, expectedStartTime uint64) error {
	deadline := time.Now().Add(cleanupDrainTimeout)
	for {
		stat, err := system.Stat(pid)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("inspect process %d: %w", pid, err)
		}
		if expectedStartTime != 0 && stat.StartTime != expectedStartTime {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("process %d is still present in state %q", pid, stat.State)
		}
		cleanupSleep(cleanupDrainInterval)
	}
}

func killContainerCgroupProcesses(c *Container) error {
	manager := c.cgroupManager
	if manager == nil || !manager.Exists() {
		return nil
	}

	// A frozen cgroup cannot process SIGKILL until it is thawed. cgroup.kill
	// and the fallback signal path both expect a runnable cgroup.
	if err := manager.Freeze(cgroups.Thawed); err != nil {
		logrus.Debugf("thaw cgroup %q before cleanup: %v", manager.Path(""), err)
	}

	var killErr error
	for attempt := 0; ; attempt++ {
		killErr = signalAllProcesses(manager, unix.SIGKILL)
		if killErr == nil {
			break
		}
		if errors.Is(killErr, ErrCgroupNotExist) || !manager.Exists() {
			return nil
		}
		if attempt >= len(cleanupRetryDelays) {
			break
		}
		cleanupSleep(cleanupRetryDelays[attempt])
	}
	if killErr != nil {
		return killErr
	}

	reapChildZombies()
	return waitForCgroupProcessesGone(manager)
}

func waitForCgroupProcessesGone(manager cgroups.Manager) error {
	deadline := time.Now().Add(cleanupDrainTimeout)

	for {
		pids, err := manager.GetAllPids()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) ||
				errors.Is(err, unix.ENODEV) || errors.Is(err, ErrCgroupNotExist) {
				return nil
			}
			return fmt.Errorf("read cgroup processes: %w", err)
		}
		if len(pids) == 0 {
			return nil
		}

		reapChildZombies()
		if !time.Now().Before(deadline) {
			return fmt.Errorf("cgroup %q still contains %d process(es): %v", manager.Path(""), len(pids), pids)
		}
		cleanupSleep(cleanupDrainInterval)
	}
}

func removeContainerCgroup(c *Container) error {
	manager := c.cgroupManager
	if manager == nil || !manager.Exists() {
		return nil
	}

	var lastErr error
	for attempt := 0; ; attempt++ {
		lastErr = manager.Destroy()
		if lastErr == nil && !manager.Exists() {
			return nil
		}
		if !manager.Exists() {
			return nil
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("Destroy returned nil but cgroup path still exists")
		}
		if attempt >= len(cleanupRetryDelays) {
			break
		}
		cleanupSleep(cleanupRetryDelays[attempt])
	}

	if manager.Exists() {
		if pids, err := manager.GetAllPids(); err == nil && len(pids) > 0 {
			lastErr = errors.Join(lastErr, fmt.Errorf("cgroup still contains processes: %v", pids))
		}
	}
	return fmt.Errorf("remove cgroup %q after %d attempt(s): %w",
		manager.Path(""), len(cleanupRetryDelays)+1, lastErr)
}

func removeIntelRdtGroup(manager *intelrdt.Manager) error {
	var lastErr error
	for attempt := 0; ; attempt++ {
		lastErr = manager.Destroy()
		if lastErr == nil {
			return nil
		}
		if attempt >= len(cleanupRetryDelays) {
			break
		}
		cleanupSleep(cleanupRetryDelays[attempt])
	}
	return fmt.Errorf("remove Intel RDT group: %w", lastErr)
}

// cleanupContainerMounts explicitly removes mounts that were created in the
// host mount namespace (containers without a private mount namespace). For
// containers with NEWNS, the mount namespace and all of its mounts are
// released when the last task exits; verifyContainerMountCleanup checks that
// this happened.
func cleanupContainerMounts(c *Container) error {
	rootfs := filepath.Clean(c.config.Rootfs)
	if rootfs == "" || rootfs == "/" || c.config.Namespaces.Contains(configs.NEWNS) {
		return nil
	}
	return unmountMountsBelow(rootfs)
}

func unmountMountsBelow(rootfs string) error {
	mounts, err := mountinfo.GetMounts(nil)
	if err != nil {
		return fmt.Errorf("read mount table: %w", err)
	}

	var targets []string
	for _, mount := range mounts {
		if pathIsWithin(mount.Mountpoint, rootfs) {
			targets = append(targets, mount.Mountpoint)
		}
	}
	// Unmount child mount points before their parent rootfs bind mount.
	sort.Slice(targets, func(i, j int) bool {
		return len(targets[i]) > len(targets[j])
	})

	var errs []error
	for _, target := range targets {
		if err := unmountWithCompensation(target); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func unmountWithCompensation(target string) error {
	var lastErr error
	for attempt := 0; ; attempt++ {
		err := unix.Unmount(target, 0)
		if err == nil || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EINVAL) {
			return nil
		}
		lastErr = err
		if attempt >= len(cleanupRetryDelays) {
			break
		}
		cleanupSleep(cleanupRetryDelays[attempt])
	}

	// MNT_DETACH removes the mount from the namespace even if a stale
	// reference remains. If it still fails, the caller reports the cleanup
	// failure instead of hiding the residual mount.
	if err := unix.Unmount(target, unix.MNT_DETACH); err != nil &&
		!errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EINVAL) {
		lastErr = errors.Join(lastErr, err)
	}
	if lastErr != nil {
		return fmt.Errorf("unmount %s: %w", target, lastErr)
	}
	return nil
}

func verifyContainerMountCleanup(c *Container) error {
	var errs []error

	if c.initProcess != nil {
		pid := c.initProcess.pid()
		if pid > 0 {
			stat, err := system.Stat(pid)
			if err == nil && (c.initProcessStartTime == 0 || stat.StartTime == c.initProcessStartTime) {
				namespacePath := fmt.Sprintf("/proc/%d/ns/mnt", pid)
				if _, err := os.Lstat(namespacePath); err == nil {
					errs = append(errs, fmt.Errorf("mount namespace %s is still referenced by init pid %d", namespacePath, pid))
				} else if !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, fmt.Errorf("inspect mount namespace %s: %w", namespacePath, err))
				}
			}
		}
	}

	mounts, err := mountinfo.GetMounts(nil)
	if err != nil {
		return fmt.Errorf("read mount table for verification: %w", err)
	}
	rootfs := filepath.Clean(c.config.Rootfs)
	stateDir := filepath.Clean(c.stateDir)
	for _, mount := range mounts {
		if mountReferencesPath(mount, rootfs) || mountReferencesPath(mount, stateDir) {
			errs = append(errs, fmt.Errorf("residual mount at %q (source=%q root=%q type=%s)",
				mount.Mountpoint, mount.Source, mount.Root, mount.FSType))
		}
	}

	return errors.Join(errs...)
}

func mountReferencesPath(mount *mountinfo.Info, path string) bool {
	if path == "" || path == "/" {
		return false
	}
	return pathIsWithin(mount.Mountpoint, path) ||
		pathIsWithin(mount.Root, path) ||
		mount.Source == path ||
		strings.HasPrefix(mount.Source, path+string(os.PathSeparator))
}

func pathIsWithin(path, root string) bool {
	path = filepath.Clean(path)
	root = filepath.Clean(root)
	return path == root || strings.HasPrefix(path, root+string(os.PathSeparator))
}
