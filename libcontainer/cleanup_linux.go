package libcontainer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"

	"github.com/opencontainers/runc/libcontainer/configs"
)

// cleanupRootfsMount unmounts the container's rootfs when it lives in the host
// (or an otherwise shared) mount namespace. When the container has a private
// mount namespace, the kernel tears all of its mounts down automatically once
// the last process in that namespace exits, so there is nothing to do here.
//
// The unmount is always performed before any directory is removed. Removing a
// directory that still hosts a mount would leave a dangling mount behind,
// which can leak into the host and put it in an inconsistent state.
//
// The operation is idempotent: a missing path or a path that is no longer a
// mount point is treated as success, so a retry after a partial failure keeps
// working against the actual state of the environment.
func cleanupRootfsMount(c *Container) error {
	if c.config == nil || c.config.Rootfs == "" {
		return nil
	}
	// A private mount namespace is cleaned up by the kernel on its own.
	if c.config.Namespaces.IsPrivate(configs.NEWNS) {
		return nil
	}
	return unmountIfMounted(c.config.Rootfs)
}

// unmountIfMounted recursively detaches the mount at target together with any
// mounts nested underneath it. umount(2) with MNT_DETACH is not recursive on
// its own, so the whole subtree has to be enumerated and unmounted deepest
// first, mirroring `umount -R --lazy`. It returns nil when the path does not
// exist or hosts no mount, which makes repeated cleanup calls safe.
func unmountIfMounted(target string) error {
	target = filepath.Clean(target)

	mounts, err := mountinfo.GetMounts(func(info *mountinfo.Info) (skip, stop bool) {
		mp := filepath.Clean(info.Mountpoint)
		// Keep the target itself and every mount nested below it.
		return mp != target && !isPathWithin(mp, target), false
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return nil
		}
		return fmt.Errorf("unable to list mounts under %s: %w", target, err)
	}
	if len(mounts) == 0 {
		// Nothing is mounted at or below target; nothing to do.
		return nil
	}

	// Unmount children before their parents. Sorting deepest first guarantees a
	// child is never left orphaned on top of a parent that was already
	// detached.
	sort.SliceStable(mounts, func(i, j int) bool {
		return mountDepth(mounts[i].Mountpoint) > mountDepth(mounts[j].Mountpoint)
	})

	var errs []error
	for _, info := range mounts {
		if err := detachMount(info.Mountpoint); err != nil {
			errs = append(errs, err)
		}
	}

	// Verify the result against the real mount table rather than assuming the
	// unmounts succeeded. Any mount still present means the environment did not
	// converge and the caller must be told so it can retry.
	remaining, err := mountinfo.GetMounts(func(info *mountinfo.Info) (skip, stop bool) {
		mp := filepath.Clean(info.Mountpoint)
		return mp != target && !isPathWithin(mp, target), false
	})
	if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
		errs = append(errs, fmt.Errorf("unable to verify unmount of %s: %w", target, err))
	}
	if len(remaining) > 0 {
		errs = append(errs, fmt.Errorf("rootfs %s still has %d mounted point(s) after unmount", target, len(remaining)))
	}
	return errors.Join(errs...)
}

// detachMount lazily unmounts a single mount point, tolerating the case where
// it has already disappeared (a successful end state).
func detachMount(mountPoint string) error {
	// MNT_DETACH avoids EBUSY when the mount is still temporarily referenced
	// (for example by a process that is exiting). The mount is disconnected
	// immediately and freed by the kernel once the last reference is gone.
	if err := unix.Unmount(mountPoint, unix.MNT_DETACH); err != nil {
		// EINVAL means the target stopped being a mount point between listing
		// and unmounting; ENOENT means the path vanished. Both are fine.
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("unable to unmount %s: %w", mountPoint, err)
	}
	return nil
}

// isPathWithin reports whether child is target itself or located inside target.
func isPathWithin(child, target string) bool {
	if child == target {
		return true
	}
	return strings.HasPrefix(child, target+string(os.PathSeparator))
}

// mountDepth counts the number of components in an absolute path.
func mountDepth(path string) int {
	return len(strings.Split(filepath.Clean(path), string(os.PathSeparator)))
}
