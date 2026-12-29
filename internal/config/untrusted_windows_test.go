//go:build windows

package config

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadUntrustedRefusesALink: on Windows as on Unix, ReadUntrusted refuses a file the
// account could have made anything of when it is a symbolic link, junction, or hardlink at
// the leaf itself (or past the size asked), while ReadUntrustedIn refuses parent junctions
// and symbolic links along the path.
func TestReadUntrustedRefusesALink(t *testing.T) {
	dir := t.TempDir()

	ok := filepath.Join(dir, "subnets.json")
	if err := os.WriteFile(ok, []byte(`{"subnets": []}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if b, err := ReadUntrusted(ok, 1<<20); err != nil || string(b) != `{"subnets": []}` {
		t.Errorf("ReadUntrusted = %q, %v", b, err)
	}

	if _, err := ReadUntrusted(ok, 4); err == nil {
		t.Error("a file past the size asked was read")
	}

	elsewhere := t.TempDir()

	secret := filepath.Join(elsewhere, "shadow")
	if err := os.WriteFile(secret, []byte("SYSTEM's"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A symbolic link needs SeCreateSymbolicLinkPrivilege, which CI's runners hold.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatalf("make a symbolic link: %v", err)
	}

	hard := filepath.Join(dir, "hard")
	if err := os.Link(secret, hard); err != nil {
		t.Fatal(err)
	}

	// A junction needs no privilege at all, which is what makes it the account's way in.
	junction := filepath.Join(dir, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, elsewhere).CombinedOutput(); err != nil {
		t.Fatalf("make a junction: %v\n%s", err, out)
	}

	for _, path := range []string{link, hard, junction} {
		if b, err := ReadUntrusted(path, 1<<20); err == nil {
			t.Errorf("%s was read: %q", path, b)
		}
	}
}

func TestReadUntrustedIn(t *testing.T) {
	base := t.TempDir()
	meta := filepath.Join(base, "meta")
	if err := os.MkdirAll(meta, 0o700); err != nil {
		t.Fatal(err)
	}

	content := "[default]\naws_access_key_id = VNTEST\n"
	if err := os.WriteFile(filepath.Join(meta, "s3.creds"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := ReadUntrustedIn(base, `meta\s3.creds`, 64<<10)
	if err != nil || string(b) != content {
		t.Fatalf("ReadUntrustedIn valid backslash = %q, %v", b, err)
	}

	b, err = ReadUntrustedIn(base, "meta/s3.creds", 64<<10)
	if err != nil || string(b) != content {
		t.Fatalf("ReadUntrustedIn valid slash = %q, %v", b, err)
	}

	if _, err := ReadUntrustedIn(base, `meta\s3.creds`, 8); err == nil {
		t.Error("ReadUntrustedIn exceeded max size but succeeded")
	}

	// Missing leaf and missing parent must satisfy errors.Is(err, fs.ErrNotExist).
	for _, rel := range []string{`meta\missing.creds`, `nometa\s3.creds`} {
		if _, err := ReadUntrustedIn(base, rel, 64<<10); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("ReadUntrustedIn(%q) err = %v, want errors.Is(_, fs.ErrNotExist)", rel, err)
		}
	}

	// Reject bad segments, backslash traversal, drive-relative paths, and ADS ':'.
	for _, rel := range []string{
		"", ".", "..", `..\secret`, "../secret", `meta\..\meta\s3.creds`, `meta\.\s3.creds`,
		`C:s3.creds`, `C:\s3.creds`, `meta\s3.creds:stream`, `meta:stream\s3.creds`,
	} {
		if _, err := ReadUntrustedIn(base, rel, 64<<10); err == nil {
			t.Errorf("ReadUntrustedIn(%q) succeeded, want error", rel)
		}
	}

	// 3-segment path where segment "b" is a regular file must report the full joined path a\b.
	segA := filepath.Join(base, "a")
	if err := os.MkdirAll(segA, 0o700); err != nil {
		t.Fatal(err)
	}
	segB := filepath.Join(segA, "b")
	if err := os.WriteFile(segB, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("a", "b", "c"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn(a\\b\\c) succeeded when b is a file")
	} else if !strings.Contains(err.Error(), segB) || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadUntrustedIn(a\\b\\c) error = %q, want path %q and not fs.ErrNotExist", err.Error(), segB)
	}

	// Directory leaf must be refused.
	if _, err := ReadUntrustedIn(base, "meta", 64<<10); err == nil {
		t.Error("ReadUntrustedIn accepted directory leaf")
	}

	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "s3.creds")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Hardlink leaf must be refused without reporting fs.ErrNotExist.
	hardLeaf := filepath.Join(meta, "hard.creds")
	if err := os.Link(outsideFile, hardLeaf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("meta", "hard.creds"), 64<<10); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadUntrustedIn(hardlink leaf) err = %v, want non-ErrNotExist refusal", err)
	}

	// NTFS junctions (parent pointing outside, intra-root parent, and leaf) need no privilege.
	juncParent := filepath.Join(base, "juncmeta")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", juncParent, outside).CombinedOutput(); err != nil {
		t.Fatalf("make outside junction: %v\n%s", err, out)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("juncmeta", "s3.creds"), 64<<10); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadUntrustedIn(outside junction parent) err = %v, want non-ErrNotExist refusal", err)
	}

	juncIntra := filepath.Join(base, "juncintra")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", juncIntra, meta).CombinedOutput(); err != nil {
		t.Fatalf("make intra-root junction: %v\n%s", err, out)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("juncintra", "s3.creds"), 64<<10); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadUntrustedIn(intra-root junction parent) err = %v, want non-ErrNotExist refusal", err)
	}

	juncLeaf := filepath.Join(meta, "juncleaf")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", juncLeaf, outside).CombinedOutput(); err != nil {
		t.Fatalf("make leaf junction: %v\n%s", err, out)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("meta", "juncleaf"), 64<<10); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadUntrustedIn(junction leaf) err = %v, want non-ErrNotExist refusal", err)
	}

	// Symlink parent and leaf must be refused (SeCreateSymbolicLinkPrivilege is held on CI runners).
	symParent := filepath.Join(base, "symmeta")
	if err := os.Symlink(outside, symParent); err != nil {
		t.Fatalf("make parent symbolic link: %v", err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("symmeta", "s3.creds"), 64<<10); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadUntrustedIn(symlink parent) err = %v, want non-ErrNotExist refusal", err)
	}

	symLeaf := filepath.Join(meta, "sym.creds")
	if err := os.Symlink(outsideFile, symLeaf); err != nil {
		t.Fatalf("make leaf symbolic link: %v", err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("meta", "sym.creds"), 64<<10); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadUntrustedIn(symlink leaf) err = %v, want non-ErrNotExist refusal", err)
	}
}
