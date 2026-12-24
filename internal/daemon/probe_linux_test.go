package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/veil-net/conflux/internal/config"
)

func TestUnprivilegedPortStartWithUplinkAndListeners(t *testing.T) {
	sysctl := filepath.Join(t.TempDir(), "ip_unprivileged_port_start")
	if err := os.WriteFile(sysctl, []byte("80\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		cfg  *config.Config
		want int
	}{
		"no uplink": {
			cfg:  &config.Config{Mode: config.ModeProxy},
			want: 80,
		},
		"uplink without host listeners": {
			cfg:  &config.Config{Mode: config.ModeProxy, Uplink: "/dev/ttyUSB0"},
			want: 1024,
		},
		"uplink with S3Listen": {
			cfg: &config.Config{
				Mode:   config.ModeDataNode,
				Uplink: "/dev/ttyUSB0",
				Data:   &config.DataNode{Enabled: true, S3Listen: "127.0.0.1:443"},
			},
			want: 80,
		},
		"uplink with DNSListen": {
			cfg: &config.Config{
				Mode:      config.ModeProxy,
				Uplink:    "/dev/ttyUSB0",
				DNSListen: "127.0.0.1:53",
			},
			want: 80,
		},
		"uplink with overlay S3Listen": {
			cfg: &config.Config{
				Mode:   config.ModeDataNode,
				Uplink: "/dev/ttyUSB0",
				Data:   &config.DataNode{Enabled: true, S3Listen: "overlay:443"},
			},
			want: 1024,
		},
		"observe mode": {
			cfg:  &config.Config{Mode: config.ModeObserve},
			want: 1024,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := unprivilegedPortStart(tc.cfg, sysctl); got != tc.want {
				t.Errorf("unprivilegedPortStart = %d, want %d", got, tc.want)
			}
		})
	}
}
