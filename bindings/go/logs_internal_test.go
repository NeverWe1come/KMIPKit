package kmipkit

import (
	"log/slog"
	"testing"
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
