package cli

import (
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
)

func TestReportParsedDataNodeMaxObjectAndZone(t *testing.T) {
	out, _ := captureUI(t)
	cfg := &config.Config{Mode: config.ModeDataNode, Data: &config.DataNode{Enabled: true}}

	reportParsedDataNode(cfg, anchorctl.DataStatus{
		Running:        true,
		AnchorAttached: true,
		Zone:           "eu-west-1a",
		MaxObjectBytes: 1 << 30,
	})
	s := out.String()
	if !strings.Contains(s, "zone") || !strings.Contains(s, "eu-west-1a") {
		t.Errorf("expected zone row with eu-west-1a:\n%s", s)
	}
	if !strings.Contains(s, "max object") || !strings.Contains(s, "1 GiB") {
		t.Errorf("expected max object row with 1 GiB:\n%s", s)
	}

	out.Reset()
	reportParsedDataNode(cfg, anchorctl.DataStatus{
		Running:        true,
		AnchorAttached: true,
		Zone:           "eu-west-1a",
		MaxObjectBytes: 0,
	})
	s = out.String()
	if strings.Contains(s, "max object") {
		t.Errorf("expected max object row omitted when 0:\n%s", s)
	}
}
