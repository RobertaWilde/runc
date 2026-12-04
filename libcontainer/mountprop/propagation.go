// Package mountprop models the propagation state of container mount points
// as a tree and validates the resulting topology before runc performs any
// mount operation.
//
// Mount propagation modes are the OCI runtime-spec mount options
// "private", "rprivate", "shared", "rshared", "slave", "rslave",
// "unbindable" and "runbindable". The four underlying kernel propagation
// states (MS_PRIVATE, MS_SHARED, MS_SLAVE, MS_UNBINDABLE) are mutually
// exclusive, while the "r" prefix adds the MS_REC recursive modifier.
package mountprop

import (
	"errors"
	"fmt"
	"strings"
)

// Mode is the mutually exclusive kernel propagation state of a mount.
type Mode uint8

const (
	// ModeUnspecified means no propagation mode was configured for a mount.
	ModeUnspecified Mode = iota
	// ModePrivate corresponds to MS_PRIVATE ("private"/"rprivate").
	ModePrivate
	// ModeShared corresponds to MS_SHARED ("shared"/"rshared").
	ModeShared
	// ModeSlave corresponds to MS_SLAVE ("slave"/"rslave").
	ModeSlave
	// ModeUnbindable corresponds to MS_UNBINDABLE ("unbindable"/"runbindable").
	ModeUnbindable
)

// String returns the canonical non-recursive OCI option name for the mode.
func (m Mode) String() string {
	switch m {
	case ModePrivate:
		return "private"
	case ModeShared:
		return "shared"
	case ModeSlave:
		return "slave"
	case ModeUnbindable:
		return "unbindable"
	default:
		return ""
	}
}

// Valid reports whether m is one of the defined propagation states.
func (m Mode) Valid() bool {
	switch m {
	case ModePrivate, ModeShared, ModeSlave, ModeUnbindable:
		return true
	default:
		return false
	}
}

// IsSet reports whether m is a concrete propagation state.
func (m Mode) IsSet() bool { return m != ModeUnspecified }

// Propagation is the canonical propagation configuration of a single mount
// point: one propagation state plus the optional recursive (MS_REC) modifier.
type Propagation struct {
	// Mode is the propagation state. ModeUnspecified means no propagation
	// option was set.
	Mode Mode
	// Recursive is true for the "r" variants (rprivate, rshared, rslave,
	// runbindable), which apply the change to the whole mount subtree.
	Recursive bool
}

// String returns the canonical OCI mount option representing p. It returns
// an empty string when no propagation mode is set.
func (p Propagation) String() string {
	name := p.Mode.String()
	if name == "" {
		return ""
	}
	if p.Recursive {
		return "r" + name
	}
	return name
}

// IsSet reports whether a propagation state was configured.
func (p Propagation) IsSet() bool {
	return p.Mode != ModeUnspecified
}

// ErrUnknownMode is wrapped by ModeError when a propagation option name is
// not one of the OCI-defined modes.
var ErrUnknownMode = errors.New("unknown mount propagation mode")

// ModeError describes an unparseable propagation mode name.
type ModeError struct {
	// Name is the unrecognized option token.
	Name string
}

func (e *ModeError) Error() string {
	return fmt.Sprintf("%s %q: supported modes are %s",
		ErrUnknownMode, e.Name, strings.Join(ModeNames(), ", "))
}

// Unwrap returns ErrUnknownMode so errors.Is can classify the failure.
func (e *ModeError) Unwrap() error { return ErrUnknownMode }

// ErrConflictingModes is wrapped by ConflictError when a mount is asked to
// use more than one mutually exclusive propagation state (for example
// "shared" together with "private"). The kernel rejects such combinations
// with EINVAL when passed to a single mount(2) call; runc used to apply the
// flags as separate syscalls in option order, silently letting the last one
// win.
var ErrConflictingModes = errors.New("conflicting mount propagation modes")

// ConflictError describes an illegal combination of propagation states.
type ConflictError struct {
	// Path is the destination of the mount whose configuration conflicts,
	// when known.
	Path string
	// Modes lists the distinct propagation states that were requested.
	Modes []Mode
	// Options lists the option tokens (or flag entries) that caused it.
	Options []string
}

func (e *ConflictError) Error() string {
	var b strings.Builder
	b.WriteString(ErrConflictingModes.Error())
	if e.Path != "" {
		fmt.Fprintf(&b, " for mount %q", e.Path)
	}
	names := make([]string, 0, len(e.Modes))
	for _, m := range e.Modes {
		names = append(names, m.String())
	}
	fmt.Fprintf(&b, ": %s requested together", strings.Join(names, "+"))
	if len(e.Options) > 0 {
		fmt.Fprintf(&b, " (options: %s)", strings.Join(e.Options, ", "))
	}
	return b.String()
}

// Unwrap returns ErrConflictingModes so errors.Is can classify the failure.
func (e *ConflictError) Unwrap() error { return ErrConflictingModes }

// modeTable maps the OCI propagation option names to their canonical
// propagation configuration.
var modeTable = map[string]Propagation{
	"private":     {Mode: ModePrivate},
	"rprivate":    {Mode: ModePrivate, Recursive: true},
	"shared":      {Mode: ModeShared},
	"rshared":     {Mode: ModeShared, Recursive: true},
	"slave":       {Mode: ModeSlave},
	"rslave":      {Mode: ModeSlave, Recursive: true},
	"unbindable":  {Mode: ModeUnbindable},
	"runbindable": {Mode: ModeUnbindable, Recursive: true},
}

// ModeNames returns all supported OCI propagation option names in a stable
// order.
func ModeNames() []string {
	return []string{
		"private", "rprivate",
		"shared", "rshared",
		"slave", "rslave",
		"unbindable", "runbindable",
	}
}

// ParseMode parses a single OCI mount propagation option token.
//
// An empty string yields the zero Propagation (ModeUnspecified, nil error),
// which represents "no propagation configured". Any other token that is not
// one of the eight OCI propagation modes returns a *ModeError wrapping
// ErrUnknownMode.
func ParseMode(name string) (Propagation, error) {
	if name == "" {
		return Propagation{}, nil
	}
	p, ok := modeTable[name]
	if !ok {
		return Propagation{}, &ModeError{Name: name}
	}
	return p, nil
}

// IsModeOption reports whether option is one of the OCI propagation mode
// tokens. Non-propagation mount options (flags and filesystem data options)
// return false and are left to the regular mount-option parser.
func IsModeOption(option string) bool {
	_, ok := modeTable[option]
	return ok
}

// Merge combines propagation configurations coming from several option
// tokens or flag entries belonging to the same mount.
//
// All entries must describe the same propagation state; the recursive
// modifier is merged with OR semantics (an "r" variant anywhere makes the
// result recursive). Distinct states produce a *ConflictError wrapping
// ErrConflictingModes. Entries with ModeUnspecified are ignored.
func Merge(parts ...Propagation) (Propagation, error) {
	var merged Propagation
	for _, part := range parts {
		if part.Mode == ModeUnspecified {
			continue
		}
		if !part.Mode.Valid() {
			return Propagation{}, &ModeError{Name: fmt.Sprintf("mode(%d)", uint8(part.Mode))}
		}
		if !merged.Mode.IsSet() {
			merged.Mode = part.Mode
		} else if merged.Mode != part.Mode {
			return Propagation{}, &ConflictError{Modes: []Mode{merged.Mode, part.Mode}}
		}
		merged.Recursive = merged.Recursive || part.Recursive
	}
	return merged, nil
}

// ParseOptions extracts and merges the propagation modes from a list of OCI
// mount options. Tokens that are not propagation mode names are ignored (they
// are mount flags or filesystem-specific data handled elsewhere).
//
// It returns a *ConflictError if the options request more than one
// propagation state for the same mount (for example "shared,private").
func ParseOptions(options []string) (Propagation, error) {
	parts := make([]Propagation, 0, len(options))
	seen := make([]string, 0, len(options))
	for _, option := range options {
		p, err := ParseMode(option)
		if err != nil {
			continue
		}
		if p.IsSet() {
			parts = append(parts, p)
			seen = append(seen, option)
		}
	}
	merged, err := Merge(parts...)
	if err != nil {
		if conflict, ok := errors.AsType[*ConflictError](err); ok {
			conflict.Options = seen
		}
		return Propagation{}, err
	}
	return merged, nil
}
