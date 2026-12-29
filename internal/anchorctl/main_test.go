package anchorctl_test

import (
	"fmt"
	"os"
	"strings"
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
			fmt.Println("10:40:44  ... 2 events dropped (watcher behind)")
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

	if len(os.Args) > 1 && os.Args[1] == "data" && os.Getenv("CONFLUX_TEST_FAKE_DATA") == "check-env" {
		for _, a := range os.Args[2:] {
			if strings.Contains(a, "s3-secret-key") {
				fmt.Fprintf(os.Stderr, "secret flag on argv: %s\n", a)
				os.Exit(2)
			}
		}
		if got, ok := os.LookupEnv("ANCHOR_S3_SECRET_KEY"); ok {
			if want := os.Getenv("CONFLUX_TEST_EXPECT_S3_SECRET"); want == "" || got != want {
				fmt.Fprintf(os.Stderr, "unexpected ANCHOR_S3_SECRET_KEY=%q (want %q)\n", got, want)
				os.Exit(3)
			}
		} else if want := os.Getenv("CONFLUX_TEST_EXPECT_S3_SECRET"); want != "" {
			fmt.Fprintf(os.Stderr, "missing ANCHOR_S3_SECRET_KEY (want %q)\n", want)
			os.Exit(4)
		}
		fmt.Println("running:         true")
		fmt.Println("anchor_attached: true")
		fmt.Println("dir:             /tmp/data")
		fmt.Println("buckets:         0  objects: 0  shards: 0  active_streams: 0")
		os.Exit(0)
	}

	if len(os.Args) > 1 && os.Args[1] == "data" && os.Getenv("CONFLUX_TEST_FAKE_DATA") == "fail-secret" {
		fmt.Fprintln(os.Stderr, "failed with literal secret: very-secret-stderr-key-12345")
		os.Exit(1)
	}

	if len(os.Args) > 1 && os.Args[1] == "data" && len(os.Args) > 2 && os.Args[2] == "-rotate-s3-keys" {
		switch os.Getenv("CONFLUX_TEST_FAKE_ROTATE") {
		case "ok":
			if len(os.Args) != 3 {
				fmt.Fprintf(os.Stderr, "unexpected argv: %v\n", os.Args[1:])
				os.Exit(2)
			}
			if v, ok := os.LookupEnv("ANCHOR_S3_SECRET_KEY"); ok {
				fmt.Fprintf(os.Stderr, "ambient ANCHOR_S3_SECRET_KEY not stripped: %q\n", v)
				os.Exit(3)
			}
			fmt.Println("AWS_ACCESS_KEY_ID=VNROT01")
			fmt.Println("AWS_SECRET_ACCESS_KEY=rotated-secret-value-99999")
			fmt.Println("AWS_DEFAULT_REGION=ap-southeast-2")
			fmt.Println("endpoint_url=http://127.0.0.1:9000")
			os.Exit(0)
		case "fail-secret":
			fmt.Fprintln(os.Stderr, "rotate failed: AWS_SECRET_ACCESS_KEY=rotated-stderr-secret-88888")
			os.Exit(1)
		case "incomplete":
			fmt.Println("AWS_SECRET_ACCESS_KEY=incomplete-secret-77777")
			os.Exit(0)
		}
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

	if len(os.Args) > 1 && os.Args[1] == "peers" {
		switch os.Getenv("CONFLUX_TEST_FAKE_PEERS") {
		case "ok":
			fmt.Println("ANCHOR       RELAY  STATE      CARRIER  OVERLAY     IPV4         REACH     RTT")
			fmt.Println("anchordata1  yes    connected  udp      fd80::2     10.8.0.2     nat-cone  14ms")
			os.Exit(0)
		case "not-running":
			fmt.Fprintln(os.Stderr, "anchorctl: no anchor is running")
			os.Exit(1)
		case "fail":
			fmt.Fprintln(os.Stderr, "anchorctl: connection error")
			os.Exit(1)
		}
	}

	pathstest.Main(m)
}
