//go:build linux

package mountprop

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// stateFlag returns the kernel mount(2) propagation state bit for m.
func (m Mode) stateFlag() int {
	switch m {
	case ModePrivate:
		return unix.MS_PRIVATE
	case ModeShared:
		return unix.MS_SHARED
	case ModeSlave:
		return unix.MS_SLAVE
	case ModeUnbindable:
		return unix.MS_UNBINDABLE
	default:
		return 0
	}
}

// Flags returns the mount(2) flag value corresponding to p, including
// MS_REC when Recursive is set. It returns 0 for ModeUnspecified.
func (p Propagation) Flags() int {
	flags := p.Mode.stateFlag()
	if p.Recursive {
		flags |= unix.MS_REC
	}
	return flags
}

// PropagationFromFlags decodes a single mount(2) propagation flag value
// (as stored in configs.Mount.PropagationFlags entries or
// configs.Config.RootPropagation) into the canonical Propagation model.
//
// A value that combines two propagation state bits (which the kernel rejects
// with EINVAL) is reported as a *ConflictError. A value with no propagation
// state bit yields the zero Propagation.
func PropagationFromFlags(flags int) (Propagation, error) {
	states := []struct {
		bit  int
		mode Mode
	}{
		{unix.MS_PRIVATE, ModePrivate},
		{unix.MS_SHARED, ModeShared},
		{unix.MS_SLAVE, ModeSlave},
		{unix.MS_UNBINDABLE, ModeUnbindable},
	}
	var p Propagation
	for _, s := range states {
		if flags&s.bit != 0 {
			if p.Mode.IsSet() {
				return Propagation{}, &ConflictError{
					Modes:   []Mode{p.Mode, s.mode},
					Options: []string{fmt.Sprintf("0x%x", flags)},
				}
			}
			p.Mode = s.mode
		}
	}
	p.Recursive = flags&unix.MS_REC != 0
	return p, nil
}

// MergeFlags canonicalizes the propagation flag entries stored in
// configs.Mount.PropagationFlags.
//
// runc historically appended one flag value per propagation option and
// applied them as separate mount(2) calls in option order, so e.g.
// ["shared", "private"] produced [MS_SHARED, MS_PRIVATE] and silently ended
// up private. MergeFlags rejects distinct states across entries (or within a
// single value) as an illegal combination and merges the MS_REC modifier.
func MergeFlags(flagEntries []int) (Propagation, error) {
	parts := make([]Propagation, 0, len(flagEntries))
	options := make([]string, 0, len(flagEntries))
	for _, flags := range flagEntries {
		p, err := PropagationFromFlags(flags)
		if err != nil {
			return Propagation{}, err
		}
		if p.IsSet() {
			parts = append(parts, p)
			options = append(options, fmt.Sprintf("0x%x", flags))
		}
	}
	merged, err := Merge(parts...)
	if err != nil {
		if conflict, ok := errors.AsType[*ConflictError](err); ok {
			conflict.Options = options
		}
		return Propagation{}, err
	}
	return merged, nil
}

// RootAnchorPropagation resolves the propagation of the synthetic root node
// that anchors every top-level configured mount.
//
// configs.Config.RootPropagation == 0 means runc's prepareRoot applies
// MS_SLAVE|MS_REC to the container root (and makes the rootfs parent
// non-shared), so the anchor is a recursive slave. An explicit value is
// canonicalized and validated.
func RootAnchorPropagation(rootPropagation int) (Propagation, error) {
	if rootPropagation == 0 {
		return Propagation{Mode: ModeSlave, Recursive: true}, nil
	}
	return PropagationFromFlags(rootPropagation)
}
