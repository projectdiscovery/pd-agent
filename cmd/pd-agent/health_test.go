package main

import (
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/pd-agent/pkg/agentdb"
	"github.com/projectdiscovery/pd-agent/pkg/natsrpc"
)

func TestHealthStatus(t *testing.T) {
	now := time.Now()
	running := []agentdb.Task{{Type: "scan", TaskID: "s1", StartedAt: now.Add(-3 * time.Hour)}}

	tests := []struct {
		name         string
		tasks        []agentdb.Task
		abandoned    int64
		lastProgress time.Time
		want         string
		reason       string
	}{
		{name: "idle", want: "ok"},
		{name: "task making progress", tasks: running, lastProgress: now.Add(-time.Minute), want: "ok"},
		{name: "task stalled", tasks: running, lastProgress: now.Add(-2 * time.Hour), want: "degraded", reason: "no chunk progress"},
		{name: "task stalled before first chunk", tasks: running, want: "degraded", reason: "no chunk progress"},
		{name: "fresh task, old progress", tasks: []agentdb.Task{{StartedAt: now.Add(-time.Minute)}}, lastProgress: now.Add(-5 * time.Hour), want: "ok"},
		{name: "abandoned chunks while idle", abandoned: 2, want: "degraded", reason: "2 abandoned chunk"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := healthStatus(tt.tasks, tt.abandoned, tt.lastProgress, now)
			if got != tt.want {
				t.Errorf("health = %q, want %q (reason %q)", got, tt.want, reason)
			}
			if !strings.Contains(reason, tt.reason) || (tt.reason == "" && reason != "") {
				t.Errorf("reason = %q, want it to contain %q", reason, tt.reason)
			}
		})
	}
}

func TestHandleHealthCheck_ReportsHealth(t *testing.T) {
	r := &Runner{options: &Options{}, agentStartTime: time.Now()}
	r.activeTasksCache.Store(&activeTasksCacheEntry{expiresAt: time.Now().Add(time.Minute)})

	resp, err := r.handleHealthCheck(t.Context(), "health-check", nil)
	if err != nil {
		t.Fatal(err)
	}
	hc := resp.(natsrpc.HealthCheckData)
	if hc.Health != "ok" {
		t.Errorf("health = %q, want ok", hc.Health)
	}
}
