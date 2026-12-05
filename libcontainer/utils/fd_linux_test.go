//go:build linux

package utils

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openNullFD(t *testing.T) int {
	t.Helper()
	fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func openNullFDs(t *testing.T, count int) []int {
	t.Helper()
	fds := make([]int, 0, count)
	for range count {
		fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("open fd %d of %d: %v", len(fds), count, err)
		}
		fds = append(fds, fd)
	}
	t.Cleanup(func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	})
	return fds
}

func fdIsOpen(t *testing.T, fd int) bool {
	t.Helper()
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err == nil {
		return true
	}
	if errors.Is(err, unix.EBADF) {
		return false
	}
	t.Fatalf("fcntl fd %d: %v", fd, err)
	return false
}

func TestFDInheritanceFilterWhitelist(t *testing.T) {
	fds := openNullFDs(t, 3)
	whitelisted := fds[1]

	table := NewFDInheritanceTable("test", []int{whitelisted, whitelisted})
	table.Inherit(fds[0], fds[1], fds[2], fds[0])
	minFD := fds[0]
	if err := table.Filter(minFD); err != nil {
		t.Fatal(err)
	}
	if err := table.Verify(); err != nil {
		t.Fatal(err)
	}

	if !fdIsOpen(t, whitelisted) {
		t.Fatalf("whitelisted fd %d was closed", whitelisted)
	}
	flags, err := unix.FcntlInt(uintptr(whitelisted), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.FD_CLOEXEC != 0 {
		t.Fatalf("whitelisted fd %d still has FD_CLOEXEC set", whitelisted)
	}
	for _, fd := range []int{fds[0], fds[2]} {
		if fdIsOpen(t, fd) {
			t.Fatalf("non-whitelisted fd %d was not closed", fd)
		}
		if table.Rows[fd].CloseState != FDCloseClosed {
			t.Errorf("fd %d close state = %s, want closed", fd, table.Rows[fd].CloseState)
		}
	}
	if table.Rows[whitelisted].CloseState != FDCloseWhitelisted {
		t.Errorf("whitelisted fd %d close state = %s", whitelisted, table.Rows[whitelisted].CloseState)
	}
}

func TestFDInheritanceFilterAndVerify(t *testing.T) {
	fds := openNullFDs(t, 2)

	table := NewFDInheritanceTable("test", []int{fds[1]})
	if err := table.FilterAndVerify(fds[0]); err != nil {
		t.Fatal(err)
	}
	if !fdIsOpen(t, fds[1]) {
		t.Fatalf("whitelisted fd %d was closed", fds[1])
	}
	if fdIsOpen(t, fds[0]) {
		t.Fatalf("non-whitelisted fd %d was not closed", fds[0])
	}
}

func TestFDInheritanceFilterClosesNotCloseOnExec(t *testing.T) {
	fd := openNullFD(t)
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}

	table := NewFDInheritanceTable("test", nil)
	table.Inherit(fd)
	if err := table.Filter(fd); err != nil {
		t.Fatal(err)
	}
	if err := table.Verify(); err != nil {
		t.Fatal(err)
	}
	if fdIsOpen(t, fd) {
		t.Fatalf("fd %d without FD_CLOEXEC was not closed", fd)
	}
}

func TestFDInheritanceFilterEmptyWhitelist(t *testing.T) {
	fds := openNullFDs(t, 2)

	table := NewFDInheritanceTable("test", nil)
	table.Inherit(fds...)
	if err := table.Filter(fds[0]); err != nil {
		t.Fatal(err)
	}
	if err := table.Verify(); err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if fdIsOpen(t, fd) {
			t.Fatalf("fd %d survived an empty whitelist", fd)
		}
	}
}

func TestFDInheritanceFilterAlreadyClosed(t *testing.T) {
	fd := openNullFD(t)
	table := NewFDInheritanceTable("test", nil)
	table.Inherit(fd, fd)

	if err := unix.Close(fd); err != nil {
		t.Fatal(err)
	}
	if err := table.Filter(fd); err != nil {
		t.Fatalf("closing an already-closed fd must not fail filtering: %v", err)
	}
	if err := table.Verify(); err != nil {
		t.Fatal(err)
	}
	if got := table.Rows[fd].CloseState; got != FDCloseAlreadyClosed {
		t.Errorf("close state = %s, want already-closed", got)
	}
}

func TestFDInheritanceFilterDuplicate(t *testing.T) {
	fd := openNullFD(t)
	closed := 0

	table := NewFDInheritanceTable("test", nil)
	table.closeFD = func(fd int) error {
		closed++
		return unix.Close(fd)
	}
	table.Inherit(fd, fd, fd)
	if len(table.Rows) != 1 {
		t.Fatalf("duplicate fd produced %d rows, want 1", len(table.Rows))
	}

	if err := table.Filter(fd); err != nil {
		t.Fatal(err)
	}
	if closed != 1 {
		t.Fatalf("duplicate fd was closed %d times, want 1", closed)
	}
}

func TestFDInheritanceLeakDetection(t *testing.T) {
	fd := openNullFD(t)
	table := NewFDInheritanceTable("test", nil)
	table.Inherit(fd)
	table.closeFD = func(int) error { return nil }

	if err := table.Filter(fd); err != nil {
		t.Fatal(err)
	}
	err := table.Verify()
	if err == nil {
		t.Fatal("expected a file descriptor leak")
	}
	var leakErr *FDLeakError
	if !errors.As(err, &leakErr) {
		t.Fatalf("expected FDLeakError, got %T: %v", err, err)
	}
	if len(leakErr.FDs) != 1 || leakErr.FDs[0] != fd {
		t.Errorf("leaked fds = %v, want [%d]", leakErr.FDs, fd)
	}
}

func TestFDInheritanceFilterTenThousandFDsUnder100ms(t *testing.T) {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	const fdCount = 10000
	wantLimit := uint64(fdCount + 64)
	if limit.Cur < wantLimit {
		oldLimit := limit
		limit.Cur = wantLimit
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
			t.Skipf("cannot raise RLIMIT_NOFILE to %d: %v", wantLimit, err)
		}
		t.Cleanup(func() { _ = unix.Setrlimit(unix.RLIMIT_NOFILE, &oldLimit) })
	}

	fds := openNullFDs(t, fdCount)
	table := NewFDInheritanceTable("test", nil)
	captureStart := time.Now()
	if err := table.CaptureOpenFDs(fds[0]); err != nil {
		t.Fatal(err)
	}
	captureElapsed := time.Since(captureStart)

	start := time.Now()
	err := table.Filter(fds[0])
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 100*time.Millisecond {
		t.Fatalf("filtering %d fds took %s, want <= 100ms", fdCount, elapsed)
	}
	verifyStart := time.Now()
	if err := table.Verify(); err != nil {
		t.Fatal(err)
	}
	verifyElapsed := time.Since(verifyStart)
	t.Logf("captured %d fds in %s, filtered in %s, verified in %s", fdCount, captureElapsed, elapsed, verifyElapsed)
}

func ExampleFDInheritanceTable() {
	table := NewFDInheritanceTable("runc init", nil)
	table.Whitelist(100, 101)
	table.Inherit(100, 101, 102, 102)
	fmt.Print(table.String())
	// Output:
	// process	fd	inherited	whitelisted	close-state
	// runc init	100	true	true	whitelisted
	// runc init	101	true	true	whitelisted
	// runc init	102	true	false	inherited
}
