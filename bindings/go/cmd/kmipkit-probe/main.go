//go:build !kmipkit_no_probe

// The command kmipkit-probe measures what a KMIP server needs beyond the
// standard and writes its profile and a report, leaving nothing of its own
// on the server.
//
//	kmipkit-probe --help
//	kmipkit-probe --host kms.example.com --ca ca.pem --cert client.pem \
//	    --key client.key --out results
//
// All of it is in the library (kmipkit.ProbeCommand): the options, the files
// and the exit code are those of the command of every other language
// (docs/probe.md in the repository). What this adds is the signals: the
// first Ctrl-C or SIGTERM stops the measuring, and what was made is destroyed
// before the program ends; the second ends it there.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// Once told, a signal does again what it does by default.
	context.AfterFunc(ctx, stop)
	// Nobody reads what it prints (kmipkit-probe | head): it goes on, where
	// Go would end it at the first write, and the cleanup with it.
	ignoreBrokenPipes()
	code, err := kmipkit.ProbeCommand(ctx, os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "kmipkit-probe:", err)
	}
	os.Exit(code)
}
