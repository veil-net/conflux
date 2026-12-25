package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/paths"
)

// Starting anchord with what decide gave it, and nothing else.
//
// privilege settles what the supervisor can actually give: an account it can make and
// that can run anchord here, and the capabilities the supervisor itself holds. Anything
// it cannot give, anchord runs as the supervisor does, which is never more than it was
// before, and says why. prepare then lays out what that identity reaches -- a run
// directory of its own for the socket, and an anchor directory of its own -- and spawn
// starts it.

// errRespawn ends a cycle so that the next starts anchord with what it now needs: a port
// the first enrolment named, an uplink device that has appeared, a host that changed.
var errRespawn = errors.New("anchord needs different privilege now, so it is started again")

// copyFileMax bounds one file copied between the two anchor directories. anchor's caches
// are kilobytes; anything near this is not one of them.
const copyFileMax = 16 << 20

// smokeTimeout bounds the anchord -h privilege smoke check.
const smokeTimeout = 10 * time.Second

// privilege decides who anchord runs as, and settles what the supervisor can give.
func (s *Supervisor) privilege(ctx context.Context, cfg *config.Config) Privilege {
	return s.privilegeFor(ctx, cfg, manifestPort(s))
}

// privilegeFor is privilege for a credential naming port, or 0 before there is one. The
// decision it gives is kept, for redecided.
func (s *Supervisor) privilegeFor(ctx context.Context, cfg *config.Config, port int) Privilege {
	p := s.decision(ctx, cfg, port)
	s.decided = p

	if p.Account {
		if why := s.dropTo(ctx, &p); why != "" {
			p = asSupervisor(why)
		}
	}

	if !p.Account {
		p.As = supervisorName()
	}

	return p
}

// decision is who anchord is to run as with cfg and a credential naming port: decide's answer,
// held to what this supervisor can give before anything is done to give it.
func (s *Supervisor) decision(ctx context.Context, cfg *config.Config, port int) Privilege {
	p := decide(runtime.GOOS, cfg, ListenPort(cfg, port), probeHost(ctx, cfg))

	switch {
	case !p.Account:
	case s.ephemeral && p.BPF == BPFOwn:
		// The BPF devices are the installation's to give and take back: its supervisor gives
		// them back to root at every start that does not observe as its account, so an
		// ephemeral observer reading them through its own group could lose them at any moment.
		// It reads them as root instead, which needs no grant.
		p = asSupervisor("an ephemeral run leaves the BPF devices to the installed conflux, so it observes as root")
	case !s.Drop:
		p = asSupervisor("")
	default:
		if why := canDrop(&p); why != "" {
			p = asSupervisor(why)
		}
	}

	return p
}

// storedManifest decodes the credential d holds, or nil where none is stored or readable.
func storedManifest(d paths.Dirs) *enrol.Manifest {
	env, err := config.LoadManifest(d)
	if err != nil {
		return nil
	}

	m, err := enrol.Decode(env)
	if err != nil {
		return nil
	}

	return m
}

// manifestPort is the port the stored credential names, or 0 before there is one.
func manifestPort(s *Supervisor) int {
	if m := storedManifest(s.Dirs); m != nil {
		return m.ListenPort()
	}

	return 0
}

// supervisorName is who this process runs as, for a person.
func supervisorName() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}

	return "the supervisor's account"
}

// prepare lays out what anchord reaches for the identity p names, and records in p the
// anchor directory it is given.
func (s *Supervisor) prepare(p *Privilege) error {
	s.killLeftovers()

	// What is in the anchor directories that is not anchor's goes, now that nothing of the
	// account's runs: a file that will not go is said and left, and costs no start.
	if err := s.tidyAnchorDirs(); err != nil {
		s.report().Warn("could not remove what is not anchor's from its directories: %v", err)
	}

	if err := s.freshDaemonRun(*p); err != nil {
		return fmt.Errorf("prepare %s: %w", s.Dirs.DaemonRun(), err)
	}

	dir, err := s.anchorDir(*p)
	if err != nil {
		return err
	}

	p.Dir = dir

	return nil
}

// prepareDataDir validates or prepares the DataNode storage directory for p's identity.
// Custom cfg.Data.Dir paths are validated with config.CheckDataDir and never chowned;
// default managed dirs live under <root>/data (account) or <root>/data.root (root/SYSTEM)
// and are never copied across privilege flips.
func (s *Supervisor) prepareDataDir(p Privilege, cfg *config.Config) (string, error) {
	if s.ephemeral {
		want := s.Dirs.DataDir()
		if !exists(want) {
			if err := makeAnchorDir(want, p); err != nil {
				return "", fmt.Errorf("create %s: %w", want, err)
			}
		} else if !anchorDirFor(want, p) {
			return "", fmt.Errorf("%s is not owned by %s", want, p.As)
		}

		return want, nil
	}

	if cfg.Data != nil && cfg.Data.Dir != "" {
		if paths.Contains(s.Dirs.Root, cfg.Data.Dir) {
			return "", &permanentError{path: cfg.Data.Dir, err: fmt.Errorf("custom data dir %q must be outside %s (omit --data-dir to use conflux's managed data directory)", cfg.Data.Dir, s.Dirs.Root)}
		}

		if err := config.CheckDataDir(cfg.Data.Dir, dataAllowedUID(p)); err != nil {
			return "", &permanentError{path: cfg.Data.Dir, err: err}
		}

		clean := filepath.Clean(cfg.Data.Dir)
		if err := checkDataDirAccess(clean, p); err != nil {
			return "", &permanentError{path: cfg.Data.Dir, err: err}
		}

		return clean, nil
	}

	want, sibling := s.Dirs.RootDataDir(), s.Dirs.DataDir()
	if p.Account {
		want, sibling = s.Dirs.DataDir(), s.Dirs.RootDataDir()
	}

	if !exists(want) {
		if err := makeAnchorDir(want, p); err != nil {
			return "", fmt.Errorf("create %s: %w", want, err)
		}
	} else if !anchorDirFor(want, p) {
		return "", &permanentError{path: want, err: fmt.Errorf("directory is not owned by %s; refusing to re-own in place", p.As)}
	}

	if hasShards(sibling) {
		s.report().Warn("found existing DataNode shards under %s (different privilege identity); not copying them into %s automatically", sibling, want)
	}

	return want, nil
}

// hasShards reports whether dir/shards contains at least one regular shard file without
// following symlinks (including intra-root symlinks).
func hasShards(dir string) bool {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()

	f, err := root.OpenFile("shards", config.OpenUntrusted, 0)
	if err != nil {
		return false
	}
	defer f.Close()

	if fi, err := f.Stat(); err != nil || !fi.IsDir() {
		return false
	}

	for {
		entries, err := f.ReadDir(64)
		for _, e := range entries {
			if e.Type().IsRegular() {
				return true
			}

			if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}

			sf, err := root.OpenFile(filepath.Join("shards", e.Name()), config.OpenUntrusted, 0)
			if err != nil {
				continue
			}
			sfi, serr := sf.Stat()
			if serr == nil && sfi.IsDir() {
				sub, _ := sf.ReadDir(64)
				for _, se := range sub {
					if se.Type().IsRegular() {
						_ = sf.Close()
						return true
					}
				}
			}
			_ = sf.Close()
		}

		if err != nil || len(entries) == 0 {
			break
		}
	}

	return false
}

// anchorDir is the anchor directory for p's identity -- the account's, or root's -- made if
// it is not there, and holding a fresh copy of what the last anchor kept when that one was
// given the other.
//
// Never the account's for root: anchor follows a symlink in its directory, so root's
// anchord in one the account can write would write wherever the account pointed it. And
// never re-owned in place: the account can hard-link into its own directory anything it
// can name, so a chown there could hand it a file root runs. A flip copies instead.
func (s *Supervisor) anchorDir(p Privilege) (string, error) {
	d := s.Dirs

	want := d.RootAnchorDir()
	if p.Account {
		want = d.AnchorDir()
	}

	from := s.lastDir

	if from != "" && from != want && exists(from) {
		// The last anchor kept its state in the other directory: start this one from it.
	} else if _, err := os.Lstat(want); err == nil {
		if anchorDirFor(want, p) {
			return want, nil
		}

		// The account's, from an account since replaced: copied, not adopted.
		aside := want + ".old"
		if err := os.RemoveAll(aside); err != nil {
			return "", err
		}

		if err := os.Rename(want, aside); err != nil {
			return "", err
		}

		defer os.RemoveAll(aside)

		from = aside
	} else {
		from = ""
	}

	if err := os.RemoveAll(want); err != nil {
		return "", err
	}

	if err := makeAnchorDir(want, p); err != nil {
		return "", fmt.Errorf("create %s: %w", want, err)
	}

	if from != "" {
		if err := copyTree(from, want, p); err != nil {
			s.report().Warn("could not carry the anchor's state from %s to %s: %v", from, want, err)
		}
	}

	return want, nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)

	return err == nil
}

// copyTree copies the regular files and directories under from into to, which is new and
// belongs to p's identity.
//
// from may be a directory the account can write, so nothing in it is trusted: it is read
// through an os.Root, which no symlink leads out of, a file is taken only as copyFile takes
// it, and anything else -- a symlink, a FIFO, a device, on Unix a hard link to something the
// account could name but not read -- is left behind. Everything is written fresh, created
// exclusively, and owned through its descriptor.
func copyTree(from, to string, p Privilege) error {
	src, err := os.OpenRoot(from)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.OpenRoot(to)
	if err != nil {
		return err
	}
	defer dst.Close()

	return fs.WalkDir(src.FS(), ".", func(name string, e fs.DirEntry, err error) error {
		switch {
		case err != nil || name == ".":
			return nil
		case e.IsDir():
			if err := dst.Mkdir(name, 0o700); err != nil {
				return fs.SkipDir
			}

			return ownName(dst, name, p)
		case e.Type().IsRegular():
			return copyFile(src, dst, name, p)
		}

		return nil
	})
}

// copyFile copies the file name names in src into dst, if it is one to take: a regular file
// no larger than any anchor keeps, and on Unix of one name (config.Untrusted). It is opened by
// that name itself, never by what a link of that name points at (config.OpenUntrusted): on
// Windows as on Unix, a link to another file inside src is refused as one leading out of it
// is, where the os.Root alone would follow it, so a link the account puts in a file's place
// between the walk and the open copies nothing.
func copyFile(src, dst *os.Root, name string, p Privilege) error {
	in, err := src.OpenFile(name, config.OpenUntrusted, 0)
	if err != nil {
		return nil
	}
	defer in.Close()

	fi, err := in.Stat()
	if err != nil || !config.Untrusted(fi, copyFileMax) {
		return nil
	}

	out, err := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil
	}

	if err := ownFile(out, p); err != nil {
		_ = out.Close()

		return err
	}

	_, copyErr := io.Copy(out, io.LimitReader(in, copyFileMax))
	if closeErr := out.Close(); copyErr == nil {
		return closeErr
	}

	return copyErr
}

// ownName gives what dst names to p's identity, through a descriptor of it.
func ownName(dst *os.Root, name string, p Privilege) error {
	if !p.Account {
		return nil
	}

	f, err := dst.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()

	return ownFile(f, p)
}

// anchordEnv is anchord's environment: the supervisor's, without what was the service
// manager's to give the supervisor alone or conflux's own, with the token in it -- which
// keeps the token file root's -- and, for the account, who it is.
func anchordEnv(p Privilege, token string) []string {
	src := os.Environ()
	env := src[:0]

	for _, kv := range src {
		k, _, _ := strings.Cut(kv, "=")

		if anchorctl.EnvEqual(k, anchorctl.SocketEnv) || anchorctl.EnvEqual(k, anchorctl.TokenEnv) {
			continue
		}

		switch k {
		case "NOTIFY_SOCKET", "LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES":
			continue
		case "HOME", "USER", "LOGNAME":
			if p.Account && runtime.GOOS != "windows" {
				continue
			}
		}

		env = append(env, kv)
	}

	if p.Account && runtime.GOOS != "windows" {
		env = append(env, "HOME=/", "USER="+p.As, "LOGNAME="+p.As)
	}

	if token != "" {
		env = append(env, anchorctl.TokenEnv+"="+token)
	}

	return env
}

// redecided reports whether anchord would now be started with something other than what
// it was: the cycle's cue to start it again. Asked only after a start or a rebuild failed,
// of the decision alone, which it compares with the one the running anchord was started
// from: nothing is done again to give it -- the account's directories, the BPF devices
// re-owned on macOS, a LOCAL SERVICE logon on Windows -- for a start that may not follow.
func (s *Supervisor) redecided(ctx context.Context) bool {
	cfg, _, err := loadConfig(s.Dirs)
	if err != nil {
		return false
	}

	next := s.decision(ctx, cfg, manifestPort(s))
	if ctx.Err() != nil {
		return false
	}

	return !sameGrant(next, s.decided)
}

// requestRespawn asks the cycle to end, once.
func (s *Supervisor) requestRespawn() {
	select {
	case s.respawn <- struct{}{}:
	default:
	}
}

// firstLine is the first line of err, for a status row; the whole of it goes to the log.
func firstLine(err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")

	return line
}
