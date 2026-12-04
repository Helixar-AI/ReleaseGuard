package policy

import (
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
)

func TestEvaluate_TimestampIsNowByDefault(t *testing.T) {
	before := time.Now().UTC().Add(-time.Second)
	result := NewEvaluator(config.DefaultConfig()).Evaluate(nil)
	after := time.Now().UTC().Add(time.Second)

	if result.Timestamp.Before(before) || result.Timestamp.After(after) {
		t.Fatalf("Evaluate() timestamp = %s, want a time between %s and %s", result.Timestamp, before, after)
	}
}
