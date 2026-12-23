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
		case "long-line-and-block":
			buf := make([]byte, 300<<10)
			for i := range buf {
				buf[i] = 'x'
			}
			_, _ = os.Stdout.Write(buf)
			_, _ = os.Stdout.Write([]byte{'\n'})
			_ = os.Stdout.Sync()
			time.Sleep(30 * time.Second)
			os.Exit(0)
		}
	}

	if len(os.Args) > 1 && os.Args[1] == "data" && os.Getenv("CONFLUX_TEST_FAKE_DATA") == "fail-secret" {
		fmt.Fprintln(os.Stderr, "failed with literal secret: very-secret-stderr-key-12345")
		os.Exit(1)
	}

	if len(os.Args) > 1 && os.Args[1] == "data" && os.Getenv("CONFLUX_TEST_FAKE_DATA") == "1" {
		if len(os.Args) > 2 && os.Args[2] == "-stop" {
			fmt.Fprintln(os.Stderr, "data node is not running")
			os.Exit(1)
		}
		fmt.Println("running:         true")
		fmt.Println("anchor_attached: true")
		fmt.Println("dir:             /tmp/data")
		fmt.Println("buckets:         1  objects: 2  shards: 3  active_streams: 0")
		fmt.Println("  AWS_SECRET_ACCESS_KEY=super-secret-do-not-return")
		os.Exit(0)
	}

	pathstest.Main(m)
}
