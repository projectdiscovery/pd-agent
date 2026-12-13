package natsrpc

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/projectdiscovery/pd-agent/pkg/agentproto"
	"github.com/projectdiscovery/pd-agent/pkg/envconfig"
	"github.com/projectdiscovery/pd-agent/pkg/resourceprofile"
)

const drainTestConsumer = "drain-test"

type drainRun struct {
	js      jetstream.JetStream
	sem     *resourceprofile.ResizableSemaphore
	started chan struct{}
	done    chan error
}

// startDrainRun publishes one chunk and runs ConsumeChunks with processFn in
// the background, returning once the chunk is being processed.
func startDrainRun(t *testing.T, ctx context.Context, processFn func(ctx context.Context, chunk *ChunkMessage) error) *drainRun {
	t.Helper()
	ns := startJetStreamServer(t)
	_, js := jsConnect(t, ns)
	createStream(t, js, testStreamName, []string{testGroupPrefix + ".>"})
	chunkSubject := testGroupPrefix + ".scan-drain.chunks"
	publishChunk(t, js, chunkSubject, &agentproto.ScanRequest{
		ChunkID: "c1",
		Targets: map[string]int64{"target.example.com": 0},
	})

	r := &drainRun{
		js:      js,
		sem:     resourceprofile.NewResizableSemaphore(1, 1),
		started: make(chan struct{}),
		done:    make(chan error, 1),
	}
	go func() {
		r.done <- ConsumeChunks(ctx, js, testStreamName, drainTestConsumer, chunkSubject, 1, r.sem, nil,
			func(ctx context.Context, chunk *ChunkMessage) error {
				close(r.started)
				return processFn(ctx, chunk)
			})
	}()
	select {
	case <-r.started:
	case <-time.After(10 * time.Second):
		t.Fatal("chunk never started")
	}
	return r
}

func (r *drainRun) deleteConsumer(t *testing.T) {
	t.Helper()
	if err := r.js.DeleteConsumer(context.Background(), testStreamName, drainTestConsumer); err != nil {
		t.Fatalf("delete consumer: %v", err)
	}
}

func (r *drainRun) waitReturn(t *testing.T, within time.Duration, wantErr error) {
	t.Helper()
	select {
	case err := <-r.done:
		if !errors.Is(err, wantErr) {
			t.Errorf("ConsumeChunks returned %v, want %v", err, wantErr)
		}
	case <-time.After(within):
		t.Fatalf("ConsumeChunks did not return within %s", within)
	}
}

// Regression: a chunk that ignored cancellation after the server deleted the
// consumer kept ConsumeChunks waiting forever, so the agent never went idle.
func TestConsumeChunks_ConsumerDeleted_ChunkIgnoresCancel_ReturnsWithinBound(t *testing.T) {
	t.Setenv(envconfig.KeyChunkDrainTimeout, "200ms")
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()

	r := startDrainRun(t, context.Background(), func(ctx context.Context, _ *ChunkMessage) error {
		<-release
		return nil
	})
	timeoutsBefore := DrainTimeouts()
	r.deleteConsumer(t)
	// Fetch waits up to 5s before the deletion is noticed; the bound adds 200ms.
	r.waitReturn(t, 10*time.Second, nil)

	if got := DrainTimeouts() - timeoutsBefore; got != 1 {
		t.Errorf("drain timeouts = %d, want 1", got)
	}
	if got := AbandonedChunks(); got != 1 {
		t.Errorf("abandoned chunks = %d, want 1", got)
	}
	// The abandoned chunk's slot is freed so the next task is not starved.
	acquireCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := r.sem.Acquire(acquireCtx); err != nil {
		t.Fatalf("semaphore slot not released for abandoned chunk: %v", err)
	}

	// The late finish must not release the slot a second time or go negative.
	unblock()
	waitFor(t, func() bool { return AbandonedChunks() == 0 })
	if err := r.sem.Acquire(acquireCtx); err == nil {
		t.Fatal("late-finishing abandoned chunk released its semaphore slot twice")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConsumeChunks_ShutdownChunkIgnoresCancel_ReturnsWithinBound(t *testing.T) {
	t.Setenv(envconfig.KeyChunkDrainTimeout, "200ms")
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()

	ctx, cancel := context.WithCancel(context.Background())
	r := startDrainRun(t, ctx, func(ctx context.Context, _ *ChunkMessage) error {
		<-release
		return nil
	})
	cancel()
	// Fetch notices ctx only after its 5s max wait; the bound then applies
	// twice (natural drain, then after cancelling).
	r.waitReturn(t, 10*time.Second, context.Canceled)
	unblock()
	waitFor(t, func() bool { return AbandonedChunks() == 0 })
}

func TestConsumeChunks_ConsumerDeleted_ChunkHonoursCancel_DrainsNormally(t *testing.T) {
	t.Setenv(envconfig.KeyChunkDrainTimeout, "1m")
	r := startDrainRun(t, context.Background(), func(ctx context.Context, _ *ChunkMessage) error {
		<-ctx.Done()
		return nil
	})
	timeoutsBefore := DrainTimeouts()
	r.deleteConsumer(t)
	r.waitReturn(t, 10*time.Second, nil)
	if got := DrainTimeouts() - timeoutsBefore; got != 0 {
		t.Errorf("drain timeouts = %d, want 0 for a chunk that honours cancel", got)
	}
	if got := AbandonedChunks(); got != 0 {
		t.Errorf("abandoned chunks = %d, want 0", got)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func stuckInTestStep(release <-chan struct{}) { <-release }

// Regression: when the drain gave up on a stuck chunk, nothing recorded where
// the chunk was stuck, so the hang could never be traced back to a step.
func TestConsumeChunks_DrainTimeout_LogsStuckChunkStack(t *testing.T) {
	t.Setenv(envconfig.KeyChunkDrainTimeout, "200ms")
	logs := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() {
		unblock()
		waitFor(t, func() bool { return AbandonedChunks() == 0 })
	})

	r := startDrainRun(t, context.Background(), func(ctx context.Context, _ *ChunkMessage) error {
		stuckInTestStep(release)
		return nil
	})
	r.deleteConsumer(t)
	r.waitReturn(t, 10*time.Second, nil)

	out := logs.String()
	if !strings.Contains(out, "stuckInTestStep") {
		t.Fatalf("drain timeout log does not name the stuck function; logs:\n%s", out)
	}
	if strings.Contains(out, "goroutine profile:") {
		t.Fatal("log contains the full goroutine profile header; want only chunk stacks")
	}
}

// Regression: with every processing slot held by a chunk that ignored
// cancellation, the fetch loop waited for a slot on the parent ctx and never
// saw the server delete the consumer, so the bounded drain never started and
// the task was never released.
func TestConsumeChunks_ConsumerDeletedWhileWaitingForSlot_ReturnsWithinBound(t *testing.T) {
	t.Setenv(envconfig.KeyChunkDrainTimeout, "200ms")
	prevPoll := consumerGonePollInterval
	consumerGonePollInterval = 50 * time.Millisecond
	t.Cleanup(func() { consumerGonePollInterval = prevPoll })

	ns := startJetStreamServer(t)
	_, js := jsConnect(t, ns)
	createStream(t, js, testStreamName, []string{testGroupPrefix + ".>"})
	chunkSubject := testGroupPrefix + ".scan-slots.chunks"
	for _, id := range []string{"c1", "c2"} {
		publishChunk(t, js, chunkSubject, &agentproto.ScanRequest{
			ChunkID: id,
			Targets: map[string]int64{id + ".example.com": 0},
		})
	}

	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() {
		unblock()
		waitFor(t, func() bool { return AbandonedChunks() == 0 })
	})
	started := make(chan string, 2)
	sem := resourceprofile.NewResizableSemaphore(1, 1)
	done := make(chan error, 1)
	go func() {
		done <- ConsumeChunks(context.Background(), js, testStreamName, drainTestConsumer, chunkSubject, 1, sem, nil,
			func(ctx context.Context, chunk *ChunkMessage) error {
				started <- chunk.ChunkID
				<-release
				return nil
			})
	}()

	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("first chunk never started")
	}
	// The loop fetches the second chunk and blocks waiting for the only slot.
	waitFor(t, func() bool {
		info, err := js.Consumer(context.Background(), testStreamName, drainTestConsumer)
		if err != nil {
			return false
		}
		ci, err := info.Info(context.Background())
		return err == nil && ci.NumAckPending == 2
	})
	if err := js.DeleteConsumer(context.Background(), testStreamName, drainTestConsumer); err != nil {
		t.Fatalf("delete consumer: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ConsumeChunks returned %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ConsumeChunks did not return within 10s while waiting for a slot")
	}
	select {
	case id := <-started:
		t.Fatalf("chunk %s started after the consumer was deleted", id)
	default:
	}
}
