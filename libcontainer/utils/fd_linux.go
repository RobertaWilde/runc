//go:build linux

package utils

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/opencontainers/runc/internal/pathrs"
)

// FDCloseState is the close state of a file descriptor after filtering.
type FDCloseState uint8

const (
	FDCloseUnknown FDCloseState = iota
	FDCloseInherited
	FDCloseWhitelisted
	FDCloseClosed
	FDCloseAlreadyClosed
	FDCloseRuntimeKept
	FDCloseFailed
	FDCloseLeaked
)

func (s FDCloseState) String() string {
	switch s {
	case FDCloseUnknown:
		return "unknown"
	case FDCloseInherited:
		return "inherited"
	case FDCloseWhitelisted:
		return "whitelisted"
	case FDCloseClosed:
		return "closed"
	case FDCloseAlreadyClosed:
		return "already-closed"
	case FDCloseRuntimeKept:
		return "runtime-kept"
	case FDCloseFailed:
		return "close-failed"
	case FDCloseLeaked:
		return "leaked"
	default:
		return "invalid"
	}
}

// FDInheritanceRow is one row in an [FDInheritanceTable]. The inherited and
// whitelisted columns are kept separately from the close state so that a
// descriptor cannot accidentally be treated as safe merely because it was
// inherited.
type FDInheritanceRow struct {
	Inherited   bool
	Whitelisted bool
	CloseState  FDCloseState
}

// FDInheritanceTable records the inherited file descriptor set, the
// inheritance whitelist, and the close state of every descriptor for one
// process. The table is deliberately keyed by fd so duplicate fd entries in a
// captured or supplied set collapse into one row.
type FDInheritanceTable struct {
	Process string
	Rows    map[int]*FDInheritanceRow

	closeFD func(int) error
}

// NewFDInheritanceTable creates an empty table for process. The whitelist may
// contain duplicate descriptors; they are stored once.
func NewFDInheritanceTable(process string, whitelist []int) *FDInheritanceTable {
	table := &FDInheritanceTable{
		Process: process,
		Rows:    make(map[int]*FDInheritanceRow),
		closeFD: unix.Close,
	}
	table.Whitelist(whitelist...)
	return table
}

// Whitelist adds descriptors to the inheritance whitelist. Negative descriptors
// are ignored.
func (t *FDInheritanceTable) Whitelist(fds ...int) {
	for _, fd := range fds {
		if fd < 0 {
			continue
		}
		row := t.row(fd)
		row.Whitelisted = true
		if row.CloseState == FDCloseUnknown || row.CloseState == FDCloseInherited {
			row.CloseState = FDCloseWhitelisted
		}
	}
}

// WhitelistRange whitelists count consecutive descriptors starting at first.
// A negative count is a no-op.
func (t *FDInheritanceTable) WhitelistRange(first, count int) {
	if count < 0 {
		return
	}
	for fd := first; fd < first+count; fd++ {
		t.Whitelist(fd)
	}
}

// Inherit adds descriptors to the inherited set. Duplicate descriptors are
// stored once.
func (t *FDInheritanceTable) Inherit(fds ...int) {
	for _, fd := range fds {
		if fd < 0 {
			continue
		}
		row := t.row(fd)
		row.Inherited = true
		switch {
		case row.Whitelisted:
			row.CloseState = FDCloseWhitelisted
		case row.CloseState == FDCloseUnknown:
			row.CloseState = FDCloseInherited
		}
	}
}

func (t *FDInheritanceTable) row(fd int) *FDInheritanceRow {
	if t.Rows == nil {
		t.Rows = make(map[int]*FDInheritanceRow)
	}
	row, ok := t.Rows[fd]
	if !ok {
		row = &FDInheritanceRow{CloseState: FDCloseUnknown}
		t.Rows[fd] = row
	}
	return row
}

// CaptureOpenFDs snapshots the descriptors currently open in the calling
// thread that are greater than or equal to minFD, and adds them to the
// inherited set.
func (t *FDInheritanceTable) CaptureOpenFDs(minFD int) error {
	fds, err := ScanOpenFDs(minFD)
	if err != nil {
		return err
	}
	t.Inherit(fds...)
	return nil
}

// ScanOpenFDs returns the descriptors currently open in the calling thread
// that are greater than or equal to minFD. The result is sorted by fd number.
func ScanOpenFDs(minFD int) ([]int, error) {
	if minFD < 0 {
		return nil, fmt.Errorf("invalid minimum fd %d", minFD)
	}

	fdDir, closer, err := pathrs.ProcThreadSelfOpen("fd/", unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("get handle to /proc/thread-self/fd: %w", err)
	}
	defer closer()
	defer fdDir.Close()

	fdList, err := fdDir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}

	seen := make(map[int]struct{}, len(fdList))
	scanFD := int(fdDir.Fd())
	for _, fdStr := range fdList {
		fd, err := strconv.Atoi(fdStr)
		if err != nil || fd < minFD || fd == scanFD {
			continue
		}
		seen[fd] = struct{}{}
	}

	fds := make([]int, 0, len(seen))
	for fd := range seen {
		fds = append(fds, fd)
	}
	sort.Ints(fds)
	return fds, nil
}

// Filter closes every inherited descriptor greater than or equal to minFD
// unless it is whitelisted. A descriptor closed between capture and filtering
// is recorded as already closed and is not an error. Whitelisted descriptors
// have FD_CLOEXEC cleared so that the whitelist survives execve.
func (t *FDInheritanceTable) Filter(minFD int) error {
	var errs []error
	closeFD := t.closeFD
	if closeFD == nil {
		closeFD = unix.Close
	}

	for fd, row := range t.Rows {
		if !row.Inherited || fd < minFD {
			continue
		}

		if row.Whitelisted {
			if err := clearCloseOnExec(fd); err != nil {
				if errors.Is(err, unix.EBADF) {
					row.CloseState = FDCloseAlreadyClosed
				} else {
					row.CloseState = FDCloseFailed
					errs = append(errs, fmt.Errorf("fd %d: make inheritable: %w", fd, err))
				}
				continue
			}
			row.CloseState = FDCloseWhitelisted
			continue
		}

		if runtime_IsPollDescriptor(uintptr(fd)) {
			// These descriptors belong to the Go runtime and cannot be
			// closed safely. They are not useful to the container process.
			row.CloseState = FDCloseRuntimeKept
			continue
		}

		err := closeFD(fd)
		switch {
		case err == nil, errors.Is(err, unix.EINTR):
			row.CloseState = FDCloseClosed
		case errors.Is(err, unix.EBADF):
			row.CloseState = FDCloseAlreadyClosed
		default:
			row.CloseState = FDCloseFailed
			errs = append(errs, fmt.Errorf("fd %d: close: %w", fd, err))
		}
	}

	return errors.Join(errs...)
}

func clearCloseOnExec(fd int) error {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return err
	}
	if flags&unix.FD_CLOEXEC == 0 {
		return nil
	}
	_, err = unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags&^unix.FD_CLOEXEC)
	return err
}

// Verify checks the close state of the inherited set without opening any new
// file descriptors. This is important because it is called after unwanted
// descriptors have been closed and immediately before execve, when opening
// files through Go's os package would be unsafe.
func (t *FDInheritanceTable) Verify() error {
	var leaks []int
	var errs []error

	for fd, row := range t.Rows {
		if !row.Inherited || row.CloseState == FDCloseRuntimeKept {
			continue
		}

		_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		switch {
		case err == nil && row.Whitelisted:
			row.CloseState = FDCloseWhitelisted
		case err == nil:
			row.CloseState = FDCloseLeaked
			leaks = append(leaks, fd)
		case errors.Is(err, unix.EBADF):
			if row.CloseState != FDCloseClosed {
				row.CloseState = FDCloseAlreadyClosed
			}
		default:
			row.CloseState = FDCloseFailed
			errs = append(errs, fmt.Errorf("fd %d: verify close: %w", fd, err))
		}
	}

	sort.Ints(leaks)
	if len(leaks) > 0 {
		errs = append(errs, &FDLeakError{Process: t.Process, FDs: leaks})
	}
	return errors.Join(errs...)
}

// FilterAndVerify captures the current inherited fd set, closes every
// non-whitelisted descriptor, and verifies that none of those descriptors
// remain open. It does not open any descriptors after filtering.
func (t *FDInheritanceTable) FilterAndVerify(minFD int) error {
	if err := t.CaptureOpenFDs(minFD); err != nil {
		return err
	}
	filterErr := t.Filter(minFD)
	verifyErr := t.Verify()
	return errors.Join(filterErr, verifyErr)
}

// String returns a deterministic textual representation of the table. The
// columns correspond to process, inherited fd, whitelist, and close state.
func (t *FDInheritanceTable) String() string {
	fds := make([]int, 0, len(t.Rows))
	for fd := range t.Rows {
		fds = append(fds, fd)
	}
	sort.Ints(fds)

	var out strings.Builder
	out.WriteString("process\tfd\tinherited\twhitelisted\tclose-state\n")
	for _, fd := range fds {
		row := t.Rows[fd]
		fmt.Fprintf(&out, "%s\t%d\t%t\t%t\t%s\n",
			t.Process, fd, row.Inherited, row.Whitelisted, row.CloseState)
	}
	return out.String()
}

// FDLeakError reports an inherited descriptor that is still open after
// filtering.
type FDLeakError struct {
	Process string
	FDs     []int
}

func (e *FDLeakError) Error() string {
	return fmt.Sprintf("file descriptor leak in %s: %v still open", e.Process, e.FDs)
}
