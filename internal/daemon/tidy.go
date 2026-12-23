package daemon

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/service"
)

// anchorFiles are what anchor keeps in its -dir: the bootstrap cache, the realm links it
// adopted, the realm's policy store (blocks, taint records, L3/L4 rules, rate limits,
// residency, canaries, active defense, crypto gates, DNS, data ACLs/freezes, quarantines,
// and JIT grants), a list a member's Subnets order wrote, and the fallback ACME
// cache (fallback/acme-*.pem). Nothing else there is anchor's to read. anchor's own
// temporaries (.<name>-<random>.tmp) are a write anchord did not finish, and no anchord
// runs while the directory is tidied.
var anchorFiles = named("bootstrap.json", "realmlinks", "policy", "subnets.json", "fallback")

// rootNames are the root's own entries: the files rootFiles lists, and the rest of what
// conflux keeps there -- anchord's configuration, which is given to anchord's account where it
// runs as one and so is not restoreModes', and the directories -- and what the platform's
// service manager or the service copy's last move left beside them. The same names in every
// root, so read once, off a root that is nowhere.
var rootNames = func() map[string]struct{} {
	d := paths.Dirs{}

	others := []string{
		d.DaemonConfigFile(), d.Libexec(), d.AnchorDir(), d.RootAnchorDir(),
		d.DataDir(), d.RootDataDir(), d.RunDir(),
		// The copy a running Windows service's image was moved aside to, which the next Place
		// removes once nothing runs it.
		d.ServiceExecutable() + ".old",
		// FreeBSD's daemon(8)'s record of the supervisor, which rc.subr stops it by.
		d.RCPidFile(),
	}

	files := rootFiles(d)
	out := make(map[string]struct{}, len(files)+len(others))

	for _, f := range files {
		out[filepath.Base(f.path)] = struct{}{}
	}

	for _, p := range others {
		out[filepath.Base(p)] = struct{}{}
	}

	return out
}()

// rootFile is one of the root's own files restoreModes gives back to the supervisor, and the
// mode it has on Unix.
type rootFile struct {
	path string
	mode fs.FileMode
}

// rootFiles are the root's own files: what holds the identity, the configuration or a lock,
// which is nobody else's to read, and the copy of conflux the service runs, as root or SYSTEM.
func rootFiles(d paths.Dirs) []rootFile {
	return []rootFile{
		{d.ConfigFile(), 0o600}, {d.StateFile(), 0o600}, {d.ManifestFile(), 0o600}, {d.PrivilegeFile(), 0o600},
		{d.LockFile(), 0o600}, {d.ServeLockFile(), 0o600}, {d.DownFile(), 0o600}, {d.ServiceExecutable(), 0o700},
	}
}

// tidyRoot keeps the root's own entries to what conflux and anchor put there, removing
// everything else but a temporary file young enough to be another conflux's write in
// progress, and gives the root's own files back their owner and modes (restoreModes). Once a
// start, as Run puts the root back, a start that then stops on its configuration included: only
// the supervisor's own account can write there, so nothing appears between one spawn and the
// next for it to take. The run directory a start
// empties whole, and the bin directory is libexec.Sweep's.
func (s *Supervisor) tidyRoot() error {
	return errors.Join(removeExcept(s.Dirs.Root, rootEntry), s.restoreModes())
}

// rootEntry keeps one of the root's own entries, or a write in progress.
func rootEntry(e fs.DirEntry) bool {
	_, ok := rootNames[e.Name()]

	return ok || inProgress(e)
}

// tidyAnchorDirs removes from both anchor directories everything that is not anchor's. Before
// every spawn, once the account's leftovers are ended and before anything is laid out for the
// next anchord, so nothing it removes is in use: the account writes in its directory for as
// long as an anchord of its runs.
func (s *Supervisor) tidyAnchorDirs() error {
	return errors.Join(removeExcept(s.Dirs.AnchorDir(), anchorFiles), removeExcept(s.Dirs.RootAnchorDir(), anchorFiles))
}

// removeExcept removes every entry of dir that keep does not keep, going on past one that will
// not go, and returns every failure. dir is opened as a root, so an entry somebody made in it --
// a link above all, in an anchor directory, which anchord's account can write -- leads the
// removal nowhere outside it. A dir that is not there holds nothing to remove.
func removeExcept(dir string, keep func(fs.DirEntry) bool) error {
	r, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}
	defer r.Close()

	df, err := r.Open(".")
	if err != nil {
		return err
	}

	entries, err := df.ReadDir(-1)
	_ = df.Close()
	if err != nil {
		return err
	}

	var errs []error

	for _, e := range entries {
		if keep(e) {
			continue
		}

		if err := removeEntry(r, e.Name()); err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", filepath.Join(dir, e.Name()), err))
		}
	}

	return errors.Join(errs...)
}

// removeEntry is (*os.Root).RemoveAll, which a test replaces on Unix, where an entry that will
// not go cannot be made for a test that may run as root.
var removeEntry = (*os.Root).RemoveAll

// named keeps the entries called one of names.
func named(names ...string) func(fs.DirEntry) bool {
	return func(e fs.DirEntry) bool { return slices.Contains(names, e.Name()) }
}

// nothing keeps no entry.
func nothing(fs.DirEntry) bool { return false }

// inProgress reports whether e is a temporary file another conflux may still be writing: an
// atomic write's (config.TempPrefix), or the service copy's (service.StagedPrefix), younger
// than one a crash left would be, by libexec.Transient, as the live set's sweep asks of its own.
func inProgress(e fs.DirEntry) bool {
	if !strings.HasPrefix(e.Name(), config.TempPrefix) && !strings.HasPrefix(e.Name(), service.StagedPrefix) {
		return false
	}

	return libexec.Transient(e)
}
