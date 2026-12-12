//go:build !windows

package account

import (
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"time"
)

// EnsureControlGroup makes the control group where there is none, and adopts the one there is.
// Nothing where no channel is served. Only root can make one, and only root calls this.
func EnsureControlGroup() error {
	name := ControlGroup()
	if name == "" {
		return nil
	}

	if found, err := controlGroupExists(name); found || err != nil {
		return err
	}

	cmds, err := planControl(name)
	if err != nil {
		return howToCreateGroup(name, cmds, err)
	}

	for _, c := range cmds {
		if err := run(c); err != nil {
			// A second conflux making it at the same moment fails one of the two.
			if found, _ := controlGroupExists(name); found {
				return nil
			}

			return howToCreateGroup(name, cmds, err)
		}
	}

	// macOS's directory service answers for a group a moment after dscl has made it.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		found, err := controlGroupExists(name)
		if found || err != nil {
			return err
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("the group %s was created and cannot be found", name)
		}
	}
}

// RemoveControlGroup removes the control group, members and all, where there is one, and leaves
// it where it is some account's primary group (planControlRemoval).
func RemoveControlGroup() error {
	name := ControlGroup()
	if name == "" {
		return nil
	}

	g, err := user.LookupGroup(name)

	var unknown user.UnknownGroupError
	if errors.As(err, &unknown) {
		return nil
	} else if err != nil {
		return err
	}

	users, err := userDatabase()
	if err != nil {
		return err
	}

	_, shadowErr := exec.LookPath("groupdel")

	var errs []error

	for _, c := range planControlRemoval(runtime.GOOS, name, g.Gid, users, shadowErr == nil) {
		if err := run(c); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// planControlRemoval is controlRemoveCommands, or nothing where the group is some account's
// primary group: groupdel refuses to remove that one, and an account left with no group is
// worse than a group left behind. Its listed members go with it.
func planControlRemoval(goos, name, gid, users string, shadow bool) [][]string {
	if len(primaryUsersFrom(goos, users, gid)) > 0 {
		return nil
	}

	return controlRemoveCommands(goos, name, shadow)
}

// controlGroupExists reports whether the system knows a group of that name.
func controlGroupExists(name string) (bool, error) {
	_, err := user.LookupGroup(name)

	var unknown user.UnknownGroupError
	if errors.As(err, &unknown) {
		return false, nil
	}

	return err == nil, err
}

// planControl is controlCreateCommands for this host.
func planControl(name string) ([][]string, error) {
	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("groupadd"); err == nil {
			return controlCreateCommands("linux", name, true, 0), nil
		}

		if _, err := exec.LookPath("addgroup"); err == nil {
			return controlCreateCommands("linux", name, false, 0), nil
		}

		return controlCreateCommands("linux", name, true, 0),
			errors.New("this host has neither groupadd nor busybox's addgroup")
	case "darwin":
		taken, err := darwinIDs()
		if err != nil {
			return controlCreateCommands("darwin", name, false, 0), err
		}

		id, err := freeID(taken)

		return controlCreateCommands("darwin", name, false, id), err
	}

	return nil, nil
}

// howToCreateGroup is the refusal for a control group conflux could not make, with the commands
// that would.
func howToCreateGroup(name string, cmds [][]string, err error) error {
	lines := make([]string, len(cmds))
	for i, c := range cmds {
		lines[i] = "  " + shell(c)
	}

	return fmt.Errorf("could not create the group %s, whose members may use conflux's control channel: %w\n"+
		"  these create it, and then conflux install, run again, goes on, and a running service\n"+
		"  serves the channel at its next try:\n%s", name, err, strings.Join(lines, "\n"))
}
