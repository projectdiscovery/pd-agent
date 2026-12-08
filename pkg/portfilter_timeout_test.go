package pkg

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Regression: the naabu prefilter had no time limit, and on cancellation naabu
// returns partial results with a nil error, which callers took as complete.
func TestRunNaabuScan_PrefilterTimeoutReturnsError(t *testing.T) {
	t.Setenv("PDCP_PREFILTER_TIMEOUT", "2s")

	start := time.Now()
	_, err := runNaabuScan(context.Background(), []string{"192.0.2.1"}, []string{"1-3000"}, "test", "test")
	elapsed := time.Since(start)

	if err == nil && elapsed < 2*time.Second {
		t.Skipf("naabu finished in %s, before the limit; this network fails fast", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v after %s, want context.DeadlineExceeded", err, elapsed)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("prefilter took %s with a 2s limit", elapsed)
	}
}
