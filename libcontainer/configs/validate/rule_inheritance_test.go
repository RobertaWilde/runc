package validate

import (
	"testing"

	devices "github.com/opencontainers/cgroups/devices/config"
	"github.com/opencontainers/runc/libcontainer/configs"
	"github.com/opencontainers/runc/libcontainer/restrictions"
)

func TestValidateRuleInheritance(t *testing.T) {
	rule := &devices.Rule{
		Type:        devices.CharDevice,
		Major:       1,
		Minor:       1,
		Permissions: "r",
		Allow:       true,
	}

	valid := &configs.Config{
		Rootfs: "/var",
		RuleLayers: []restrictions.Layer{
			{Name: "parent", Rules: []*devices.Rule{rule}},
			{Name: "child", Rules: []*devices.Rule{rule}},
		},
	}
	if err := Validate(valid); err != nil {
		t.Fatalf("expected valid rule inheritance, got %v", err)
	}

	invalid := &configs.Config{
		Rootfs: "/var",
		RuleLayers: []restrictions.Layer{
			{Name: "parent", Rules: []*devices.Rule{rule}},
			{
				Name: "child",
				Rules: []*devices.Rule{
					{
						Type:        devices.CharDevice,
						Major:       1,
						Minor:       devices.Wildcard,
						Permissions: "r",
						Allow:       true,
					},
				},
			},
		},
	}
	if err := Validate(invalid); err == nil {
		t.Fatal("expected widening child rule to be rejected")
	}
}
