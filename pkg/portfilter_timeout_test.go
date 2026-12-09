package pkg

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// Regression: on the scan path a prefilter timeout was logged and swallowed,
// so the chunk came back with no targets and nuclei was skipped entirely.
func TestFilterTargetsByTemplatePorts_PrefilterTimeoutReturnsError(t *testing.T) {
	t.Setenv("PDCP_PREFILTER_TIMEOUT", "2s")
	dir := t.TempDir()

	var targets strings.Builder
	for p := 1; p <= 3000; p++ {
		fmt.Fprintf(&targets, "192.0.2.1:%d\n", p)
	}
	targetsFile := filepath.Join(dir, "targets.txt")
	templatesFile := filepath.Join(dir, "templates.txt")
	if err := os.WriteFile(targetsFile, []byte(targets.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(templatesFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	out, _, err := FilterTargetsByTemplatePorts(context.Background(), targetsFile, templatesFile, "test", "test")
	elapsed := time.Since(start)

	if err == nil && elapsed < 2*time.Second {
		t.Skipf("naabu finished in %s, before the limit; this network fails fast", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got out=%d targets err=%v after %s; want context.DeadlineExceeded so the caller keeps all targets", len(out), err, elapsed)
	}
}
