package transporttest

import (
	"path"
	"testing"
	"time"

	"github.com/openshift/library-go/pkg/crypto"
)

// MakeSelfSignedCA generates a self-signed CA certificate and returns
// the CA object and its PEM-encoded certificate bytes.
func MakeSelfSignedCA(t *testing.T) (*crypto.CA, []byte) {
	t.Helper()
	tmpDir := t.TempDir()
	ca, err := crypto.MakeSelfSignedCA(
		path.Join(tmpDir, "ca.crt"),
		path.Join(tmpDir, "ca.key"),
		"", "testCA", time.Hour*24,
	)
	if err != nil {
		t.Fatalf("failed to create self-signed CA: %v", err)
	}
	certPEM, _, err := ca.Config.GetPEMBytes()
	if err != nil {
		t.Fatalf("failed to get CA PEM bytes: %v", err)
	}
	return ca, certPEM
}
