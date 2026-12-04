package mountprop

import (
	"errors"
	"testing"
)

func TestParseMode(t *testing.T) {
	tests := []struct {
		name      string
		option    string
		wantMode  Mode
		wantRecur bool
		wantStr   string
	}{
		{name: "empty means unspecified", option: "", wantMode: ModeUnspecified, wantStr: ""},
		{name: "private", option: "private", wantMode: ModePrivate, wantStr: "private"},
		{name: "rprivate", option: "rprivate", wantMode: ModePrivate, wantRecur: true, wantStr: "rprivate"},
		{name: "shared", option: "shared", wantMode: ModeShared, wantStr: "shared"},
		{name: "rshared", option: "rshared", wantMode: ModeShared, wantRecur: true, wantStr: "rshared"},
		{name: "slave", option: "slave", wantMode: ModeSlave, wantStr: "slave"},
		{name: "rslave", option: "rslave", wantMode: ModeSlave, wantRecur: true, wantStr: "rslave"},
		{name: "unbindable", option: "unbindable", wantMode: ModeUnbindable, wantStr: "unbindable"},
		{name: "runbindable", option: "runbindable", wantMode: ModeUnbindable, wantRecur: true, wantStr: "runbindable"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParseMode(tc.option)
			if err != nil {
				t.Fatalf("ParseMode(%q) returned unexpected error: %v", tc.option, err)
			}
			if p.Mode != tc.wantMode || p.Recursive != tc.wantRecur {
				t.Fatalf("ParseMode(%q) = %+v, want mode=%v recursive=%v",
					tc.option, p, tc.wantMode, tc.wantRecur)
			}
			if got := p.String(); got != tc.wantStr {
				t.Fatalf("Propagation.String() = %q, want %q", got, tc.wantStr)
			}
			if tc.option != "" {
				if again, err := ParseMode(p.String()); err != nil || again != p {
					t.Fatalf("round-trip failed: ParseMode(%q) = %+v, %v; original %+v",
						p.String(), again, err, p)
				}
				if !IsModeOption(tc.option) {
					t.Fatalf("IsModeOption(%q) = false, want true", tc.option)
				}
			}
		})
	}
}

// TestParseModeUnknown covers the "传播模式未知" boundary: an unrecognized
// propagation token must be rejected with an error classifiable via
// errors.Is(ErrUnknownMode).
func TestParseModeUnknown(t *testing.T) {
	for _, option := range []string{
		"rshare",
		"sharedx",
		"rslaves",
		"RPRIVATE",
		"private,shared",
		"make-shared",
		"unknown-propagation",
	} {
		t.Run(option, func(t *testing.T) {
			_, err := ParseMode(option)
			if err == nil {
				t.Fatalf("ParseMode(%q) expected error, got nil", option)
			}
			if !errors.Is(err, ErrUnknownMode) {
				t.Fatalf("ParseMode(%q) error %v does not wrap ErrUnknownMode", option, err)
			}
			var modeErr *ModeError
			if !errors.As(err, &modeErr) {
				t.Fatalf("ParseMode(%q) error %T is not *ModeError", option, err)
			}
			if modeErr.Name != option {
				t.Fatalf("ModeError.Name = %q, want %q", modeErr.Name, option)
			}
			if IsModeOption(option) {
				t.Fatalf("IsModeOption(%q) = true, want false", option)
			}
		})
	}
}

// TestParseOptionsConflicting covers the "共享与私有混用" / illegal
// combination boundary at the OCI option level.
func TestParseOptionsConflicting(t *testing.T) {
	conflicts := [][]string{
		{"shared", "private"},
		{"private", "shared"},
		{"rshared", "rprivate"},
		{"shared", "rprivate"},
		{"rshared", "private"},
		{"slave", "shared"},
		{"rslave", "private"},
		{"unbindable", "slave"},
		{"private", "unbindable"},
		{"ro", "nodev", "shared", "private", "size=1m"},
	}
	for _, options := range conflicts {
		name := joinOptions(options)
		t.Run("conflict/"+name, func(t *testing.T) {
			p, err := ParseOptions(options)
			if err == nil {
				t.Fatalf("ParseOptions(%v) = %+v, expected conflict error", options, p)
			}
			if !errors.Is(err, ErrConflictingModes) {
				t.Fatalf("ParseOptions(%v) error %v does not wrap ErrConflictingModes", options, err)
			}
			var conflict *ConflictError
			if !errors.As(err, &conflict) {
				t.Fatalf("ParseOptions(%v) error %T is not *ConflictError", options, err)
			}
			if len(conflict.Modes) < 2 {
				t.Fatalf("ConflictError.Modes = %v, want at least two states", conflict.Modes)
			}
		})
	}

	compatible := []struct {
		options []string
		want    Propagation
	}{
		{[]string{"shared"}, Propagation{Mode: ModeShared}},
		{[]string{"shared", "rshared"}, Propagation{Mode: ModeShared, Recursive: true}},
		{[]string{"rshared", "shared"}, Propagation{Mode: ModeShared, Recursive: true}},
		{[]string{"slave", "rslave"}, Propagation{Mode: ModeSlave, Recursive: true}},
		{[]string{"rprivate", "private"}, Propagation{Mode: ModePrivate, Recursive: true}},
		{[]string{"runbindable", "unbindable"}, Propagation{Mode: ModeUnbindable, Recursive: true}},
		{[]string{"ro", "nodev", "rshared", "size=1m"}, Propagation{Mode: ModeShared, Recursive: true}},
		{[]string{"ro", "nodev"}, Propagation{}},
		{nil, Propagation{}},
	}
	for _, tc := range compatible {
		t.Run("compatible/"+joinOptions(tc.options), func(t *testing.T) {
			got, err := ParseOptions(tc.options)
			if err != nil {
				t.Fatalf("ParseOptions(%v) unexpected error: %v", tc.options, err)
			}
			if got != tc.want {
				t.Fatalf("ParseOptions(%v) = %+v, want %+v", tc.options, got, tc.want)
			}
		})
	}
}

func TestMergeDirect(t *testing.T) {
	if _, err := Merge(Propagation{Mode: ModeShared}, Propagation{Mode: ModePrivate}); !errors.Is(err, ErrConflictingModes) {
		t.Fatalf("Merge shared+private error = %v, want ErrConflictingModes", err)
	}
	merged, err := Merge(Propagation{Mode: ModeSlave}, Propagation{Mode: ModeSlave, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := (Propagation{Mode: ModeSlave, Recursive: true}); merged != want {
		t.Fatalf("Merge = %+v, want %+v", merged, want)
	}
	if _, err := Merge(Propagation{Mode: Mode(42)}); !errors.Is(err, ErrUnknownMode) {
		t.Fatalf("Merge invalid mode error = %v, want ErrUnknownMode", err)
	}
}

func joinOptions(options []string) string {
	out := ""
	for i, o := range options {
		if i > 0 {
			out += "_"
		}
		out += o
	}
	if out == "" {
		return "empty"
	}
	return out
}
