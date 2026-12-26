//go:build windows

package wintun

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
)

const (
	downloadTimeout = 90 * time.Second

	// maxZip bounds the download. The real archive is a few hundred kilobytes.
	maxZip = 10 << 20
)

// Ensure places wintun.dll beside the extracted anchord.
//
// Beside the executable specifically, because that is the first path anchor's loader
// searches -- before the system directory, and never on the legacy search path that
// includes the working directory. It lives inside the content-addressed set
// directory, so an upgraded anchor pair fetches it again into its own directory,
// which is correct: the driver belongs next to the binary that loads it.
//
// The pair is extracted first. A set directory holding anything but a finished
// extraction is debris to libexec, which clears it before extracting into it -- the DLL
// with it, had it been put there first.
func Ensure(ctx context.Context, d paths.Dirs) error {
	tools, err := libexec.Ensure(d)
	if err != nil {
		return err
	}

	target := filepath.Join(tools.Dir, DLLName)

	if present(target) {
		if !paths.OnlyAdmins(target) {
			if err := paths.Restrict(target, false); err != nil {
				return fmt.Errorf("secure %s: %w", target, err)
			}
		}

		return nil
	}

	ui.Printf("  fetching wintun %s from wintun.net\n", Version)

	zipped, err := download(ctx)
	if err != nil {
		return offline(target, err)
	}

	dll, err := extractDLL(zipped)
	if err != nil {
		return offline(target, err)
	}

	if err := config.WriteFileAtomic(target, dll, 0o600); err != nil {
		return fmt.Errorf("install %s: %w", target, err)
	}

	ui.Printf("  installed %s\n", target)

	return nil
}

// Ready reports whether the DLL is in place beside this build's extracted anchord, which a TUN
// anchor needs: what the control channel's status says of it. It extracts nothing.
func Ready(d paths.Dirs) bool {
	t, err := libexec.Extracted(d)

	return err == nil && present(filepath.Join(t.Dir, DLLName))
}

// present reports whether the DLL conflux (or an Administrator following offline()) placed is
// there. Not re-hashed on the hot path -- the archive digest is what was verified -- but it
// must be a regular file owned by SYSTEM, Administrators, or the current user whose effective
// DACL grants SYSTEM and Administrators alone: a library another account put here or could
// overwrite would be loaded by anchord as SYSTEM.
func present(path string) bool {
	fi, err := os.Lstat(path)

	return err == nil && fi.Mode().IsRegular() && fi.Size() > 0 && paths.AdminsAlone(path)
}

func downloadClient() *http.Client {
	return &http.Client{
		CheckRedirect: config.CheckRedirect(true, 10),
	}
}

func download(ctx context.Context) ([]byte, error) {
	return downloadWith(ctx, downloadClient(), ZipURL, ZipSHA256)
}

func downloadWith(ctx context.Context, client *http.Client, rawURL, wantSHA256 string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("wintun.net answered %s", resp.Status)
	}

	b, err := io.ReadAll(io.LimitReader(resp.Body, maxZip+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxZip {
		return nil, fmt.Errorf("the downloaded archive exceeds %d bytes", maxZip)
	}

	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != wantSHA256 {
		return nil, fmt.Errorf(
			"the downloaded archive is not the pinned one.\n  expected sha256 %s\n  got      sha256 %s",
			wantSHA256, got)
	}

	return b, nil
}

func extractDLL(zipped []byte) ([]byte, error) {
	r, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil {
		return nil, err
	}

	want := "wintun/bin/" + runtime.GOARCH + "/" + DLLName

	for _, f := range r.File {
		if f.Name != want {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()

		return io.ReadAll(io.LimitReader(rc, maxZip))
	}

	return nil, fmt.Errorf("the archive has no %s", want)
}

// offline says what to do by hand, and ends with the fallback that needs none of it.
func offline(target string, cause error) error {
	return fmt.Errorf(
		"a network interface on Windows needs wintun.dll, and it could not be fetched: %w\n\n"+
			"  Download wintun-%s.zip from https://www.wintun.net and put\n"+
			"  wintun\\bin\\%s\\wintun.dll at:\n"+
			"    %s\n\n"+
			"  Or run \"conflux proxy PORT=BACKEND\", which needs no interface at all",
		cause, Version, runtime.GOARCH, target)
}

// DeleteDriver removes the Wintun driver from the machine through a library conflux placed
// under d, for `conflux reset`, `conflux uninstall` and the removal of an ephemeral run's root.
// Nothing when no library was ever placed.
//
// WintunDeleteDriver removes it only while no adapter, conflux's or another program's, is in
// use: it uninstalls the driver's INF with SetupUninstallOEMInf, unforced, which refuses an INF
// a device still uses with ERROR_INF_IN_USE_BY_DEVICES, and hands that back. That is a driver
// another program still relies on, kept as it should be, and no failure.
func DeleteDriver(d paths.Dirs) error {
	path := driverLibrary(d)
	if path == "" {
		return nil
	}

	// LoadLibraryEx with LOAD_LIBRARY_SEARCH_SYSTEM32 loads path directly while
	// restricting its DLL imports (setupapi.dll, cfgmgr32.dll) to System32, never CWD.
	h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return fmt.Errorf("load %s to remove the driver: %w", path, err)
	}
	defer func() { _ = windows.FreeLibrary(h) }()

	addr, err := windows.GetProcAddress(h, "WintunDeleteDriver")
	if err != nil {
		return err
	}

	if ok, _, callErr := syscall.SyscallN(addr); ok == 0 && !errors.Is(callErr, windows.ERROR_INF_IN_USE_BY_DEVICES) {
		return fmt.Errorf("remove the Wintun driver: %w", callErr)
	}

	return nil
}

// driverLibrary is a library conflux placed in any set directory under d's bin, or "" where
// there is none. Any set's, not only this build's: the conflux running reset or uninstall may
// carry another pair than the one the supervisor extracted -- an upgrade it has not restarted
// onto, or none at all -- and every set's library is the one pinned release.
func driverLibrary(d paths.Dirs) string {
	sets, err := os.ReadDir(d.Libexec())
	if err != nil {
		return ""
	}

	for _, set := range sets {
		if path := filepath.Join(d.Libexec(), set.Name(), DLLName); set.IsDir() && present(path) {
			return path
		}
	}

	return ""
}
