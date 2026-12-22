package anchorctl_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// TestMain roots every conflux path in a directory of the run's own before any test starts,
// so a test that does not root its own reaches nothing of the machine's .conflux.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "events" {
		switch os.Getenv("CONFLUX_TEST_FAKE_EVENTS") {
		case "emit-and-exit":
			fmt.Println("10:40:44  ... 2 events were dropped; this watcher is behind")
			fmt.Println("10:40:45  peer-connected       abcd123456")
			fmt.Println("10:40:46  cred-renewal-due      expires soon")
			os.Exit(0)
		case "emit-and-block":
			fmt.Println("10:40:46  cred-renewal-due      expires soon")
			_ = os.Stdout.Sync()
			time.Sleep(30 * time.Second)
			os.Exit(0)
		}
	}

	pathstest.Main(m)
}
