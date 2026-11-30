package forensics

import (
	"errors"
	"testing"
)

func TestVerifyRequiresOneManifestWithEvidence(t *testing.T) {
	for _, input := range []string{
		"{\"version\":1}",
		"{\"version\":1,\"entries\":[]}",
		"{\"version\":1,\"entries\":[{\"path\":\"a\"}]} {}",
	} {
		if _, _, err := Verify(t.TempDir(), []byte(input)); !errors.Is(err, ErrInput) {
			t.Errorf("incomplete or trailing manifest accepted: %v", err)
		}
	}
}
