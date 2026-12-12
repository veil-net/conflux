package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/paths"
)

// installsService is a boot manager that registers whatever it is given, and records it.
type installsService struct {
	noService
	steps *[]string
}

func (s installsService) Install(string, ...string) error {
	*s.steps = append(*s.steps, "register")

	return nil
}

func (s installsService) Restart() error {
	*s.steps = append(*s.steps, "start")

	return nil
}

// TestInstallCreatesTheControlGroup: install makes the control group -- typed on its own, or
// under up, proxy, seed and observe, which install through it -- before it registers the
// service, so the group a member is added to exists once the service that answers it does.
// conflux adds nobody to it.
func TestInstallCreatesTheControlGroup(t *testing.T) {
	var steps []string

	was := installControlGroup
	installControlGroup = func() error { steps = append(steps, "group"); return nil }

	t.Cleanup(func() { installControlGroup = was })

	withServices(t, installsService{steps: &steps})
	asRoot(t, true)

	t.Cleanup(paths.UseRoot(t.TempDir()))

	if _, errOut, code := capture(t, "install"); code != ExitOK {
		t.Fatalf("install exited %d:\n%s", code, errOut)
	}

	if want := []string{"group", "register"}; !slices.Equal(steps[:min(2, len(steps))], want) {
		t.Errorf("install took %q, want %q", steps, want)
	}
}

// TestUninstallRemovesTheControlGroup: uninstall leaves no trace of conflux, so the control group
// it made goes, and reset, which removes what uninstall does but conflux, takes it too.
func TestUninstallRemovesTheControlGroup(t *testing.T) {
	for _, verb := range []string{"uninstall", "reset"} {
		t.Run(verb, func(t *testing.T) {
			removed := false

			was := uninstallControlGroup
			uninstallControlGroup = func() ([]string, error) { removed = true; return nil, nil }

			t.Cleanup(func() { uninstallControlGroup = was })

			withServices(t, noService{})
			asRoot(t, true)

			t.Cleanup(paths.UseRoot(t.TempDir()))

			if _, errOut, code := capture(t, verb, "--yes"); code != ExitOK {
				t.Fatalf("%s --yes exited %d:\n%s", verb, code, errOut)
			}

			if !removed {
				t.Errorf("%s left the control group", verb)
			}
		})
	}
}

// restartsService is a boot manager that registers what it is given and records each restart.
type restartsService struct {
	noService
	restarts *int
}

func (restartsService) Install(string, ...string) error { return nil }
func (r restartsService) Restart() error                { *r.restarts++; return nil }

// TestInstallStartsTheServiceToServeTheChannel: where the control channel is served, install
// with nothing configured starts the service, so the channel answers as install returns -- an
// app hands its first credential in over it -- where the BSDs, which serve none, register the
// service and start nothing, as before.
func TestInstallStartsTheServiceToServeTheChannel(t *testing.T) {
	restarts := 0

	withServices(t, restartsService{restarts: &restarts})
	asRoot(t, true)

	t.Cleanup(paths.UseRoot(t.TempDir()))

	out, errOut, code := capture(t, "install")
	if code != ExitOK {
		t.Fatalf("install exited %d:\n%s", code, errOut)
	}

	if want := map[bool]int{true: 1, false: 0}[control.Path() != ""]; restarts != want {
		t.Errorf("install with nothing configured restarted the service %d times, want %d:\n%s", restarts, want, out)
	}
}

// TestAControlGroupSomeoneLivesInIsSaidToBeLeft: where the control group is some account's
// primary group, which the system will not remove, reset and uninstall say so and name it.
func TestAControlGroupSomeoneLivesInIsSaidToBeLeft(t *testing.T) {
	for _, verb := range []string{"uninstall", "reset"} {
		t.Run(verb, func(t *testing.T) {
			was := uninstallControlGroup
			uninstallControlGroup = func() ([]string, error) { return []string{"app"}, nil }

			t.Cleanup(func() { uninstallControlGroup = was })

			withServices(t, noService{})
			asRoot(t, true)

			t.Cleanup(paths.UseRoot(t.TempDir()))

			out, errOut, code := capture(t, verb, "--yes")
			if code != ExitOK {
				t.Fatalf("%s --yes exited %d:\n%s", verb, code, errOut)
			}

			if !strings.Contains(out, "is the primary group of app") {
				t.Errorf("%s does not say the group it left, and whose it is:\n%s", verb, out)
			}

			if strings.Contains(out, "Nothing of conflux is left") || strings.Contains(out, "the control group are gone") {
				t.Errorf("%s says the group it left is gone:\n%s", verb, out)
			}
		})
	}
}
