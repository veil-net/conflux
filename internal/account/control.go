package account

import (
	"runtime"
	"strconv"

	"github.com/veil-net/conflux/internal/control"
)

// ControlComment is the control group's comment, where the platform keeps one (RealName on
// macOS, the comment on Windows), so a person reading the group list can tell what it is.
const ControlComment = "conflux control"

// ControlGroup is the group whose members may use the supervisor's control channel: made by
// `conflux install`, removed by `conflux reset` and `conflux uninstall`, and given members by
// whoever installs the app that uses it, never by conflux. "" where no channel is served (the
// BSDs), which has no group.
//
// A group of this name is conflux's, whoever made it: install adopts one that is there already,
// and reset and uninstall remove it. The name is the one the channel's socket's group and the
// pipe's DACL name, and nothing else on the system means it.
func ControlGroup() string { return controlGroupFor(runtime.GOOS) }

// controlGroupFor is ControlGroup on goos: wherever control.PathFor serves the channel, and
// nowhere else.
func controlGroupFor(goos string) string {
	switch {
	case control.PathFor(goos) == "":
		return ""
	case goos == "windows":
		return "Conflux Control"
	}

	return "conflux-control"
}

// controlCreateCommands is what makes the control group on goos: a system group with shadow's
// groupadd, or busybox's addgroup where shadow is not installed, and on macOS a directory-service
// group given id, which macOS has no tool to pick. Nothing where no channel is served.
func controlCreateCommands(goos, name string, shadow bool, id int) [][]string {
	switch goos {
	case "linux":
		if !shadow {
			return [][]string{{"addgroup", "-S", name}}
		}

		return [][]string{{"groupadd", "--system", name}}
	case "darwin":
		g := "/Groups/" + name

		return [][]string{
			{"dscl", ".", "-create", g},
			{"dscl", ".", "-create", g, "PrimaryGroupID", strconv.Itoa(id)},
			{"dscl", ".", "-create", g, "RealName", ControlComment},
			{"dscl", ".", "-create", g, "Password", "*"},
		}
	}

	return nil
}

// controlRemoveCommands undoes controlCreateCommands.
func controlRemoveCommands(goos, name string, shadow bool) [][]string {
	switch goos {
	case "linux":
		if !shadow {
			return [][]string{{"delgroup", name}}
		}

		return [][]string{{"groupdel", name}}
	case "darwin":
		return [][]string{{"dscl", ".", "-delete", "/Groups/" + name}}
	}

	return nil
}
