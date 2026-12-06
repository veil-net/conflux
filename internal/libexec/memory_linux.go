//go:build linux

package libexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/veil-net/conflux/anchor"
)

// InMemory is this build's pair in sealed memory files, for an ephemeral run, which puts no
// binary on disk. Each is run by its /proc/self/fd name, which names the file in whichever
// process opens it: conflux, or a child between fork and exec, after the drop to another
// account as well, since a process may always read its own descriptors. The descriptors are
// close-on-exec, so nothing conflux starts inherits them -- the kernel opens the file it is
// to run before it closes them -- and held for as long as this process runs, made once.
//
// ErrNoMemoryExec where the kernel will not run one: vm.memfd_noexec=2, or a policy --
// SELinux's among them -- that refuses it, or no /proc.
func InMemory() (*Tools, error) {
	ctl, err := ranInMemory()
	if err != nil {
		return nil, err
	}

	d, err := memAnchord()
	if err != nil {
		return nil, err
	}

	return &Tools{Anchord: d, Anchorctl: ctl, SetID: anchor.SetID()}, nil
}

// AnchorctlInMemory is InMemory's anchorctl alone, for what only asks: a reader of an
// ephemeral run, help, and a pass-through to a socket the user names. It is started once and
// ended at once, not run as InMemory's is: starting it is where a kernel that will not run a
// program from memory says so -- execve's EACCES, ENOEXEC or ENOENT -- and then this is
// ErrNoMemoryExec and the caller takes its next source. What only asks runs anchorctl to an
// end anyway, and running it to an end once before that cost `conflux help` a quarter of its
// time.
func AnchorctlInMemory() (*Tools, error) {
	ctl, err := startedInMemory()
	if err != nil {
		return nil, err
	}

	return &Tools{Anchorctl: ctl, SetID: anchor.SetID()}, nil
}

// memFile holds a sealed memfd path together with its *os.File so the descriptor
// stays reachable (preventing finalizer close) without a shared mutable slice.
type memFile struct {
	path string
	file *os.File
}

var (
	memAnchorctlFile = sync.OnceValues(func() (memFile, error) { return memfd("anchorctl", anchor.Anchorctl()) })
	memAnchordFile   = sync.OnceValues(func() (memFile, error) { return memfd("anchord", anchor.Anchord()) })

	memAnchorctl = func() (string, error) {
		m, err := memAnchorctlFile()
		return m.path, err
	}

	memAnchord = func() (string, error) {
		m, err := memAnchordFile()
		return m.path, err
	}

	// ranInMemory is memAnchorctl run once, as an extraction is: what refuses to run it says
	// so here, and an ephemeral run puts the pair on disk instead, rather than finding out at
	// anchord's start.
	ranInMemory = sync.OnceValues(func() (string, error) {
		path, err := memAnchorctl()
		if err != nil {
			return "", err
		}

		ctx, cancel := context.WithTimeout(context.Background(), smokeTimeout)
		defer cancel()

		if out, err := exec.CommandContext(ctx, path, "help").CombinedOutput(); err != nil {
			return "", fmt.Errorf("%w: anchorctl from memory: %v %s", ErrNoMemoryExec, err, strings.TrimSpace(string(out)))
		}

		return path, nil
	})

	// startedInMemory is memAnchorctl once it has been started (starts).
	startedInMemory = sync.OnceValues(func() (string, error) {
		path, err := memAnchorctl()
		if err != nil {
			return "", err
		}

		if err := starts(path); err != nil {
			return "", err
		}

		return path, nil
	})
)

// starts starts the program at path, and ends it as soon as it has started, before it has
// done anything: execve's answer is what says whether this system runs it at all, and
// ErrNoMemoryExec where it does not.
func starts(path string) error {
	cmd := exec.Command(path)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: anchorctl from memory: %v", ErrNoMemoryExec, err)
	}

	_ = cmd.Process.Kill()
	_ = cmd.Wait()

	return nil
}

// memfd is a sealed, executable memory file holding content, by the name a process sees it at.
func memfd(name string, content []byte) (memFile, error) {
	if !anchor.Supported {
		return memFile{}, fmt.Errorf("%w: this build carries no anchor binaries", ErrNoMemoryExec)
	}

	const flags = unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING

	// MFD_EXEC asks for an executable one where vm.memfd_noexec makes them sealed against it by
	// default; a kernel before 6.3 does not know it, and runs every memory file.
	fd, err := unix.MemfdCreate(name, flags|unix.MFD_EXEC)
	if errors.Is(err, unix.EINVAL) {
		fd, err = unix.MemfdCreate(name, flags)
	}

	if err != nil {
		return memFile{}, fmt.Errorf("%w: memfd_create: %v", ErrNoMemoryExec, err)
	}

	f := os.NewFile(uintptr(fd), name)

	prefault(content)

	if _, err := f.Write(content); err != nil {
		_ = f.Close()

		return memFile{}, fmt.Errorf("write %s into memory: %w", name, err)
	}

	const seals = unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		_ = f.Close()

		return memFile{}, fmt.Errorf("seal %s in memory: %w", name, err)
	}

	return memFile{path: "/proc/self/fd/" + strconv.Itoa(fd), file: f}, nil
}
