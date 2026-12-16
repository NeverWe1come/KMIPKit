package kmipkit

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// Only the hint of a failure is in the names of Go: what comes before its
// mark, and the lines that are not a failure's, may be the server's words.
func TestOnlyTheHintOfALineIsInTheNamesOfGo(t *testing.T) {
	const (
		failure = "conn=1 call=1 call failed: \"kmip_locate\\u{3b} hint\"; hint: `kmip_locate`; hint: `kmip_get`"
		other   = "conn=1 call=1 profile \"a; hint: kmip_locate\""
	)
	if got := lineInGo(slog.LevelError, failure); got !=
		"conn=1 call=1 call failed: \"kmip_locate\\u{3b} hint\"; hint: `Client.Locate`; hint: `Client.Get`" {
		t.Error(got)
	}
	if got := lineInGo(slog.LevelInfo, other); got != other {
		t.Error(got)
	}
}

// A level of a library newer than this package is the most detailed.
func TestALevelThatIsNotKnownIsTrace(t *testing.T) {
	if got := levelInGo(9); got != LevelTrace {
		t.Error(got)
	}
}

// calls is a handler that gives each line to a function.
type calls func(slog.Record)

func (c calls) Enabled(context.Context, slog.Level) bool           { return true }
func (c calls) WithAttrs([]slog.Attr) slog.Handler                 { return c }
func (c calls) WithGroup(string) slog.Handler                      { return c }
func (c calls) Handle(_ context.Context, record slog.Record) error { c(record); return nil }

// A handler and another goroutine set the logs at once: the level and the
// logger that stay are of the same call, and the handles of the others go.
func TestTheLevelAndTheLoggerOfTheLogsStayTogether(t *testing.T) {
	defer DisableLogging()
	fail := func() { _, _ = Connect(&Options{Host: "127.0.0.1", Port: 1, ConnectTimeout: 100 * time.Millisecond}) }
	// Few times: on Windows a refused connection takes its whole timeout.
	for range 20 {
		var mu sync.Mutex
		var got []slog.Level // Of the logger at LevelTrace.
		all := slog.New(calls(func(record slog.Record) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, record.Level)
		}))
		var once sync.Once
		inside := make(chan struct{})
		EnableLogging(LevelTrace, slog.New(calls(func(slog.Record) {
			once.Do(func() {
				close(inside)
				EnableLogging(slog.LevelError, slog.New(calls(func(slog.Record) {})))
			})
		})))
		var both sync.WaitGroup
		both.Add(2)
		go func() { defer both.Done(); fail() }()
		go func() { defer both.Done(); <-inside; EnableLogging(LevelTrace, all) }()
		both.Wait()
		mu.Lock()
		got = nil
		mu.Unlock()
		fail()
		level, _ := LoggingLevel()
		mu.Lock()
		if (level == LevelTrace) != (len(got) > 0) {
			t.Fatalf("at %v, %d lines for the logger of %v", level, len(got), LevelTrace)
		}
		mu.Unlock()
	}
	DisableLogging()
	if len(destinations.handles) != 0 {
		t.Errorf("%d handles left", len(destinations.handles))
	}
}
