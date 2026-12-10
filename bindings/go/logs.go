package kmipkit

/*
#include <stdint.h>
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"log/slog"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LevelTrace is the level of the library's most detailed lines, below
// slog.LevelDebug: each message as text without its secrets, and the steps
// of TLS and of the transport.
const LevelTrace = slog.Level(-8)

// logLevels are the levels of the library, the most detailed first, and
// those of log/slog.
var logLevels = []struct {
	library uint32
	level   slog.Level
}{
	{C.KMIP_LOG_TRACE, LevelTrace},
	{C.KMIP_LOG_DEBUG, slog.LevelDebug},
	{C.KMIP_LOG_INFO, slog.LevelInfo},
	{C.KMIP_LOG_WARN, slog.LevelWarn},
	{C.KMIP_LOG_ERROR, slog.LevelError},
}

var (
	// logging is held while the logs are turned on or off.
	logging sync.Mutex
	// logger is where the lines go: the program's, or the default if nil.
	logger atomic.Pointer[slog.Logger]
)

// EnableLogging turns the library's logs on: each line, from level up, goes
// to logger, or to slog.Default() (the one at the time of the line) if
// logger is nil. The line is the message of the record; its attribute
// "target" is the part of the library that wrote it ("kmipkit::client",
// "kmipkit::transport", "kmipkit::pool"...).
//
//	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
//	kmipkit.EnableLogging(slog.LevelDebug, logger)
//
// level is slog.LevelError, LevelWarn, LevelInfo, LevelDebug or
// [LevelTrace]. The logger's handler has a level of its own, which the
// lines must pass too: that of slog.Default() is slog.LevelInfo unless the
// program sets another (slog.SetLogLoggerLevel).
//
// The logs are off by default. Without changing the program,
// KMIPKIT_LOG=debug turns them on to the standard error, and
// KMIPKIT_LOG_FILE to a file; what EnableLogging sets wins over both. A
// line never carries a secret (keys, passwords, the data of cryptographic
// operations); it does carry host names and the identifiers and names of
// objects.
//
// The handler is called from any goroutine or thread that is in a call,
// while that call goes on: it must not use this package.
func EnableLogging(level slog.Level, to *slog.Logger) {
	number := uint32(C.KMIP_LOG_OFF)
	for _, known := range logLevels {
		if known.level >= level {
			number = known.library
			break
		}
	}
	logging.Lock()
	defer logging.Unlock()
	logger.Store(to)
	C.kmipkit_go_log_set(C.uint32_t(number))
}

// DisableLogging turns the library's logs off, whoever turned them on. When
// it returns, no line is being given to a logger any more.
func DisableLogging() { EnableLogging(math.MaxInt, nil) }

// LoggingLevel is the level the library's logs are at now, whoever set it
// (the program, or KMIPKIT_LOG); false if they are off.
func LoggingLevel() (slog.Level, bool) {
	now := uint32(C.kmip_log_level())
	for _, known := range logLevels {
		if known.library == now {
			return known.level, true
		}
	}
	return 0, false
}

// hintInLine is what comes before the hint in the line of a failure.
const hintInLine = "; hint: "

// lineInGo is a line of the logs with the hint at its end, if it has one,
// in the names of Go; the rest as it is: it may be the server's words.
func lineInGo(line string) string {
	at := strings.LastIndex(line, hintInLine)
	if at < 0 {
		return line
	}
	return line[:at] + inGo(line[at:])
}

//export goLog
func goLog(number C.uint32_t, target, text *C.char) {
	// A handler that panics does not cross into the library.
	defer func() { _ = recover() }()
	level := LevelTrace
	for _, known := range logLevels {
		if known.library == uint32(number) {
			level = known.level
		}
	}
	to := logger.Load()
	if to == nil {
		to = slog.Default()
	}
	ctx := context.Background()
	if !to.Enabled(ctx, level) {
		return
	}
	// No source: the line is the library's, not this function's.
	record := slog.NewRecord(time.Now(), level, lineInGo(goText(text)), 0)
	record.AddAttrs(slog.String("target", goText(target)))
	_ = to.Handler().Handle(ctx, record)
}
