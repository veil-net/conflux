package libexec

import (
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/internal/anchortest"
	"github.com/veil-net/conflux/internal/paths"
)

// TestTheUsageCopyIsTheCallersOwn: the temporary anchorctl help runs where nothing is extracted
// is the account's that asked, as well as SYSTEM's and the Administrators': held to those two
// alone, as the extracted pair is, it would not run for a user who is not elevated.
func TestTheUsageCopyIsTheCallersOwn(t *testing.T) {
	anchortest.Require(t)

	bin, done, temporary, err := ForUsage(paths.Dirs{Root: filepath.Join(t.TempDir(), "nothing-extracted")})
	if err != nil || !temporary {
		t.Fatalf("ForUsage: %s, temporary %v, %v", bin, temporary, err)
	}
	defer done()

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{filepath.Dir(bin), bin} {
		sd, err := paths.SecurityInfo(target, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}

		control, _, err := sd.Control()
		if err != nil {
			t.Fatal(err)
		}

		if control&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("%s DACL is not protected: %s", target, sd)
		}

		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil || dacl.AceCount == 0 {
			t.Fatalf("%s has no DACL: %v", target, err)
		}

		var found bool

		for i := range uint32(dacl.AceCount) {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatalf("GetAce(%s, %d): %v", target, i, err)
			}

			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
				t.Errorf("%s has unexpected ACE type %d: %s", target, ace.Header.AceType, sd)

				continue
			}

			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			switch {
			case sid.Equals(user.User.Sid):
				found = true
			case sid.Equals(paths.SystemSID()), sid.Equals(paths.AdministratorsSID()):
			default:
				t.Errorf("%s grants unexpected SID %s: %s", target, sid, sd)
			}
		}

		if !found {
			t.Errorf("%s grants %s nothing: %s", target, user.User.Sid, sd)
		}
	}
}
