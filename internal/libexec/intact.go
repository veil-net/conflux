package libexec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/veil-net/conflux/anchor"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
)

// verifiedMarker records the two binaries' files as they were last known to hold this
// build's bytes -- written by an extraction, or held to the digests by a supervisor -- their
// sizes, times and identities, so the next start that finds them so compares a stat of each
// and reads neither.
const verifiedMarker = ".verified"

// Intact is Ensure for the supervisor, which runs what it extracts as root: the set it
// returns holds exactly this build's bytes. A binary changed on disk since -- by hand, or by
// anything else -- is found by its digest and the set extracted again. A set whose files are
// as they were when last known to hold them -- as an extraction wrote them, or as they were
// last held to the digests -- is found so by a stat of each, so a start reads fifty-odd
// megabytes only when something touched them.
//
// The CLI keeps Ensure's three stats: what it runs is anchorctl, as the caller, and status
// and pass-through are paid for on every invocation.
func Intact(d paths.Dirs) (*Tools, error) {
	if !anchor.Supported {
		return nil, unsupportedErr()
	}

	t := toolsIn(d)
	if infos, ok := t.completeInfo(); ok {
		if t.verifiedInfos(infos) {
			return t, nil
		}
	} else {
		var err error
		if t, err = Ensure(d); err != nil {
			return nil, err
		}

		if t.verified() {
			return t, nil
		}
	}

	infos, ok := t.digestsMatch()
	if !ok {
		if err := t.discard(d); err != nil {
			return nil, err
		}

		var err error
		if t, err = Ensure(d); err != nil {
			return nil, err
		}

		if infos, ok = t.digestsMatch(); !ok {
			return nil, fmt.Errorf("the anchor binaries extracted to %s do not hold this conflux's bytes", t.Dir)
		}
	}

	t.writeVerified(infos)

	return t, nil
}

// Reverified records the pair's files as they are now as holding this build's bytes, for a
// caller that has just changed what a stat of them says and nothing of what they hold: the
// supervisor giving anchord to its account's group, a set Intact took moments before. A
// record that cannot be written costs the next start a read of the pair, nothing more.
//
// Written in place, not by an atomic write: the record is only ever compared whole with the
// pair's identities, so one a crash tore matches nothing, and costs that same read.
func (t *Tools) Reverified() {
	infos, ok := t.statPair()
	if !ok {
		return
	}

	t.writeVerified(infos)
}

func (t *Tools) writeVerified(infos [2]os.FileInfo) {
	var buf [192]byte
	id := t.appendIdentities(buf[:0], infos)

	path := filepath.Join(t.Dir, verifiedMarker)

	if os.WriteFile(path, id, 0o600) == nil {
		_ = paths.Restrict(path, false)
	}
}

// verified reports whether the pair's files are the ones last held to the digests.
func (t *Tools) verified() bool {
	infos, ok := t.statPair()
	if !ok {
		return false
	}

	return t.verifiedInfos(infos)
}

func (t *Tools) verifiedInfos(infos [2]os.FileInfo) bool {
	var buf [192]byte
	id := t.appendIdentities(buf[:0], infos)

	b, err := os.ReadFile(filepath.Join(t.Dir, verifiedMarker))

	return err == nil && bytes.Equal(b, id)
}

func (t *Tools) statPair() ([2]os.FileInfo, bool) {
	fiD, err := os.Lstat(t.Anchord)
	if err != nil {
		return [2]os.FileInfo{}, false
	}

	fiC, err := os.Lstat(t.Anchorctl)
	if err != nil {
		return [2]os.FileInfo{}, false
	}

	return [2]os.FileInfo{fiD, fiC}, true
}

// appendIdentities appends the record of the pair's files to dst.
func (t *Tools) appendIdentities(dst []byte, infos [2]os.FileInfo) []byte {
	names := [2]string{filepath.Base(t.Anchord), filepath.Base(t.Anchorctl)}
	for i, fi := range infos {
		dst = append(dst, names[i]...)
		dst = append(dst, ' ')
		dst = strconv.AppendInt(dst, fi.Size(), 10)
		dst = append(dst, ' ')
		dst = appendFileIdentity(dst, fi)
		dst = append(dst, '\n')
	}

	return dst
}

// digestsMatch reports whether both binaries hold the bytes this build embeds, read side by
// side, returning the file info read from each open descriptor.
func (t *Tools) digestsMatch() ([2]os.FileInfo, bool) {
	wantD, wantC := anchor.Digests()

	var (
		wg    sync.WaitGroup
		ctlOK bool
		fiC   os.FileInfo
	)

	wg.Go(func() {
		var sum string
		sum, fiC = fileDigest(t.Anchorctl)
		ctlOK = sum == wantC && fiC != nil
	})

	sumD, fiD := fileDigest(t.Anchord)
	ok := sumD == wantD && fiD != nil

	wg.Wait()

	return [2]os.FileInfo{fiD, fiC}, ok && ctlOK
}

// discard removes the set, under the extraction lock, so the next Ensure writes it afresh.
func (t *Tools) discard(d paths.Dirs) error {
	unlock, err := flock.Acquire(filepath.Join(d.Libexec(), extractionLock))
	if err != nil {
		return err
	}
	defer unlock()

	if err := os.RemoveAll(t.Dir); err != nil {
		return fmt.Errorf("remove the changed extraction at %s: %w", t.Dir, err)
	}

	return nil
}

// fileDigest is the hex SHA-256 and descriptor FileInfo of the file at path, or ("", nil)
// where it cannot be read or stated.
func fileDigest(path string) (string, os.FileInfo) {
	f, err := os.Open(path)
	if err != nil {
		return "", nil
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", nil
	}

	fi, err := f.Stat()
	if err != nil {
		return "", nil
	}

	return hex.EncodeToString(h.Sum(nil)), fi
}
