package service

import (
	"strings"
	"testing"
)

// TestSystemdUnit: the unit conflux registers, its supervisor run from the root.
func TestSystemdUnit(t *testing.T) {
	unit := systemdUnit("/var/lib/.conflux/conflux", []string{"serve"})

	for _, want := range []string{
		"\nExecStart=/var/lib/.conflux/conflux serve\n",
		"\nType=notify\n",
		"\nRestartPreventExitStatus=78 70\n",
		// The protections a system service is given that take nothing conflux or anchord's
		// host setup needs.
		"\nUMask=0077\n",
		"\nPrivateTmp=yes\n",
		"\nProtectHome=read-only\n",
		"\nProtectHostname=yes\n",
		"\nProtectControlGroups=yes\n",
		"\nLockPersonality=yes\n",
		"\nRestrictRealtime=yes\n",
		"\nRestrictSUIDSGID=yes\n",
		"\nSystemCallArchitectures=native\n",
		"\nLimitNOFILE=1048576\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("the unit has no %q:\n%s", strings.TrimSpace(want), unit)
		}
	}

	// No user and no group: a system service is root's without either, and for a unit that
	// names a user, root included, systemd 255 and later keep CAP_SYS_ADMIN across the change
	// to it, to install the system-call filters among the protections above. In a container
	// that is not privileged systemd has none to keep, and the start fails with status 217/USER.
	// The supervisor gives anchord its capabilities, and systemd must not take anchord's
	// directory back: a StateDirectory= is re-owned at every start once its group is
	// anchord's account. Nor does the unit claim a directory of its own: everything is in
	// the root, which the supervisor keeps. And no device policy: ProtectClock= brings
	// DeviceAllow=char-rtc with it, which closes every other device to anchord, /dev/net/tun
	// and an uplink's line among them.
	for _, absent := range []string{"User=", "Group=", "Capabilities=", "StateDirectory", "NoNewPrivileges",
		"RuntimeDirectory", "ConfigurationDirectory", "ProtectSystem", "ProtectKernel", "ProtectClock",
		"DeviceAllow", "DevicePolicy"} {
		if strings.Contains(unit, absent) {
			t.Errorf("the unit has %q:\n%s", absent, unit)
		}
	}
}

// TestSystemdUnitQuotesAnything: a path may hold any character, and systemd splits an
// ExecStart= on whitespace and expands a % and a $ wherever they are.
func TestSystemdUnitQuotesAnything(t *testing.T) {
	unit := systemdUnit("/opt/my tools/conflux", []string{"serve", `/srv/it's "odd" $HOME 100%\x`})

	want := `ExecStart="/opt/my tools/conflux" serve "/srv/it's \"odd\" $$HOME 100%%\\x"` + "\n"
	if !strings.Contains(unit, want) {
		t.Errorf("the unit has no\n  %s\n%s", want, unit)
	}

	nl := execLine([]string{"/bin/conflux", "a\nb\rc"})
	if strings.ContainsAny(nl, "\n\r") || nl != `/bin/conflux "a\nb\rc"` {
		t.Errorf("execLine did not escape CR/LF: %q", nl)
	}
}
