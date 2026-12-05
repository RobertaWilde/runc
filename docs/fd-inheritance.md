# File descriptor inheritance

`runc` treats every file descriptor above stdio as closed by default. File
descriptors that must reach the container process are recorded in an explicit
inheritance whitelist and filtered immediately before `execve`.

The runtime representation is `libcontainer/utils.FDInheritanceTable`. Each
row has the following columns:

| Process | Inherited fd | Whitelisted | Close state |
| --- | --- | --- | --- |
| `runc standard init` | fd captured from `/proc/thread-self/fd` | `3..3+N-1`, where `N` is the number of passed files | `whitelisted`, `closed`, `already-closed`, `runtime-kept`, `close-failed`, or `leaked` |
| `runc setns init` | fd captured from `/proc/thread-self/fd` | `3..3+N-1`, where `N` is the number of passed files | same as above |

The whitelist is separate from `FD_CLOEXEC`. A non-whitelisted descriptor is
closed even if `FD_CLOEXEC` has been cleared. This makes the close guarantee
independent of the descriptor's close-on-exec flag.

Filtering happens after the `StartContainer` hooks and immediately before
`execve`, when no further file operations may be performed. `FilterAndVerify`
does the following:

1. Snapshots the open descriptor set with one `/proc/thread-self/fd` scan.
2. Deduplicates the set through the table key.
3. Closes every inherited non-whitelisted descriptor. `EBADF` is recorded as
   `already-closed`; descriptors closed concurrently do not fail startup.
4. Clears `FD_CLOEXEC` on whitelisted descriptors so they survive `execve`.
5. Rechecks the captured descriptors with `fcntl(F_GETFD)` without opening new
   files. Any non-whitelisted descriptor that remains open is reported as an
   `FDLeakError` and aborts startup.

Go runtime poll descriptors are recorded as `runtime-kept` and are the only
intentional exception, matching the existing `UnsafeCloseFrom` behavior.

The unit test opens 10,000 descriptors and requires filtering to complete in
100 ms or less.
