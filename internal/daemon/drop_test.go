package daemon

import (
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/anchorctl"
)

func TestAnchordEnvStripsS3SecretKey(t *testing.T) {
	t.Setenv(anchorctl.S3SecretEnv, "ambient-secret")
	t.Setenv("AnChOr_s3_SeCrEt_KeY", "mixed-case-secret")

	env := anchordEnv(Privilege{Account: true, As: "conflux"}, "tok")
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, anchorctl.S3SecretEnv) {
			t.Errorf("anchordEnv leaked %q", kv)
		}
	}
}
