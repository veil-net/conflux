package account

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// TestNameFollowsThePlatform: the platform's own convention for a daemon's account.
func TestNameFollowsThePlatform(t *testing.T) {
	for _, c := range []struct{ goos, base, want string }{
		{"linux", "conflux", "conflux"},
		{"freebsd", "conflux", "conflux"},
		{"darwin", "conflux", "_conflux"},
		{"openbsd", "conflux", "_conflux"},
		{"linux", "conflux-ephemeral", "conflux-ephemeral"},
		{"darwin", "conflux-ephemeral", "_conflux-ephemeral"},
	} {
		if got := nameFor(c.goos, c.base); got != c.want {
			t.Errorf("nameFor(%q, %q) = %q, want %q", c.goos, c.base, got, c.want)
		}
	}

	// Never the installation's: an ephemeral anchord running as the
	// installation's account is one its supervisor would end.
	if Name() == EphemeralName() {
		t.Errorf("the ephemeral account is the installation's, %s", Name())
	}
}

// TestCreateCommands: a system account with no home and no shell on every platform, its
// own group made first only when there is none, and the comment that marks it conflux's.
func TestCreateCommands(t *testing.T) {
	for _, c := range []struct {
		goos             string
		useradd, grouped bool
		want             []string
	}{
		{"linux", true, false, []string{
			"groupadd --system conflux",
			"useradd --system --gid conflux --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment 'conflux anchord' conflux",
		}},
		{"linux", true, true, []string{
			"useradd --system --gid conflux --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment 'conflux anchord' conflux",
		}},
		{"linux", false, false, []string{
			"addgroup -S conflux",
			"adduser -S -D -H -h /nonexistent -s /sbin/nologin -G conflux -g 'conflux anchord' conflux",
		}},
		{"freebsd", false, false, []string{
			"pw groupadd conflux",
			"pw useradd conflux -g conflux -d /nonexistent -s /usr/sbin/nologin -c 'conflux anchord'",
		}},
		{"openbsd", false, false, []string{
			"groupadd conflux",
			"useradd -g conflux -d /var/empty -s /sbin/nologin -L daemon -c 'conflux anchord' conflux",
		}},
	} {
		var got []string
		for _, argv := range createCommands(c.goos, "conflux", c.useradd, c.grouped, 0, 0) {
			got = append(got, shell(argv))
		}

		if !slices.Equal(got, c.want) {
			t.Errorf("%s useradd=%v grouped=%v:\n got %q\nwant %q", c.goos, c.useradd, c.grouped, got, c.want)
		}
	}

	// macOS has no tool that picks an id, so one is given to the group and the user both,
	// and the account is hidden and can log in to nothing.
	mac := createCommands("darwin", "_conflux", false, false, 211, 211)
	joined := make([]string, len(mac))

	for i, argv := range mac {
		joined[i] = shell(argv)
	}

	for _, want := range []string{
		"dscl . -create /Groups/_conflux PrimaryGroupID 211",
		"dscl . -create /Users/_conflux UniqueID 211",
		"dscl . -create /Users/_conflux PrimaryGroupID 211",
		"dscl . -create /Users/_conflux UserShell /usr/bin/false",
		"dscl . -create /Users/_conflux RealName 'conflux anchord'",
		"dscl . -create /Users/_conflux Password '*'",
		"dscl . -create /Users/_conflux IsHidden 1",
	} {
		if !slices.Contains(joined, want) {
			t.Errorf("the macOS account is not made with %q:\n%s", want, strings.Join(joined, "\n"))
		}
	}

	if last := joined[len(joined)-1]; last != "dscl . -create /Users/_conflux RealName 'conflux anchord'" {
		t.Errorf("macOS RealName must be set last (lookup keys on it); last command was %q", last)
	}

	// When the group already exists on macOS, group creation is skipped and the existing GID is used.
	macGrouped := createCommands("darwin", "_conflux", false, true, 211, 350)
	var groupedJoined []string
	for _, argv := range macGrouped {
		s := shell(argv)
		groupedJoined = append(groupedJoined, s)
		if strings.Contains(s, "/Groups/") {
			t.Errorf("darwin with groupExists=true emitted group command: %s", s)
		}
	}

	if !slices.Contains(groupedJoined, "dscl . -create /Users/_conflux PrimaryGroupID 350") {
		t.Errorf("darwin with groupExists=true did not preserve existing GID 350:\n%s", strings.Join(groupedJoined, "\n"))
	}
}

// TestRemoveCommandsUndoCreate: the account first, then the group.
func TestRemoveCommandsUndoCreate(t *testing.T) {
	for goos, want := range map[string]string{
		"linux":   "userdel conflux; groupdel conflux",
		"freebsd": "pw userdel conflux; pw groupdel conflux",
		"openbsd": "userdel conflux; groupdel conflux",
		"darwin":  "dscl . -delete /Users/conflux; dscl . -delete /Groups/conflux",
	} {
		var got []string
		for _, argv := range removeCommands(goos, "conflux", true) {
			got = append(got, shell(argv))
		}

		if strings.Join(got, "; ") != want {
			t.Errorf("%s: %q, want %q", goos, strings.Join(got, "; "), want)
		}
	}
}

func TestFreeID(t *testing.T) {
	if id, err := freeID(map[int]bool{200: true, 201: true}); err != nil || id != 202 {
		t.Errorf("freeID = %d, %v; want 202", id, err)
	}

	full := map[int]bool{}
	for id := 200; id <= 400; id++ {
		full[id] = true
	}

	if _, err := freeID(full); err == nil {
		t.Error("an id was found where none is free")
	}
}

// TestHowToCreateSaysWhatToRun: an account conflux could not make is one the operator
// can, with exactly the commands conflux would have run.
func TestHowToCreateSaysWhatToRun(t *testing.T) {
	err := howToCreate("conflux", createCommands("linux", "conflux", true, false, 0, 0), errors.New("no useradd"))

	for _, want := range []string{"no useradd", "  groupadd --system conflux\n", "--comment 'conflux anchord' conflux"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal has no %q:\n%v", want, err)
		}
	}
}

// TestControlGroupCommands: the control group is a plain group, made and removed with the
// system's own tools, where the channel is served -- Linux, with shadow's tools or busybox's,
// and macOS, through the directory service with an id picked for it -- and nowhere else.
func TestControlGroupCommands(t *testing.T) {
	for _, c := range []struct {
		goos         string
		shadow       bool
		create, gone string
	}{
		{"linux", true, "groupadd --system conflux-control", "groupdel conflux-control"},
		{"linux", false, "addgroup -S conflux-control", "delgroup conflux-control"},
		{"darwin", false, "dscl . -create /Groups/conflux-control; " +
			"dscl . -create /Groups/conflux-control PrimaryGroupID 212; " +
			"dscl . -create /Groups/conflux-control RealName 'conflux control'; " +
			"dscl . -create /Groups/conflux-control Password '*'",
			"dscl . -delete /Groups/conflux-control"},
		{"freebsd", false, "", ""},
		{"openbsd", false, "", ""},
	} {
		join := func(cmds [][]string) string {
			var out []string
			for _, argv := range cmds {
				out = append(out, shell(argv))
			}

			return strings.Join(out, "; ")
		}

		name := controlGroupFor(c.goos)
		if got := join(controlCreateCommands(c.goos, name, c.shadow, 212)); got != c.create {
			t.Errorf("%s shadow=%v makes the group with %q, want %q", c.goos, c.shadow, got, c.create)
		}

		if got := join(controlRemoveCommands(c.goos, name, c.shadow)); got != c.gone {
			t.Errorf("%s shadow=%v removes the group with %q, want %q", c.goos, c.shadow, got, c.gone)
		}
	}

	if got := controlGroupFor("windows"); got != "Conflux Control" {
		t.Errorf("the Windows group is %q, want %q", got, "Conflux Control")
	}
}
