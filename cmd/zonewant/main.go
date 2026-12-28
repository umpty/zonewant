// Command zonewant compares what every name server of a domain answers with a
// file of how it should be.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/umpty/zonewant/internal/app"
)

const signalBase = 128

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 1)
	received := make(chan os.Signal, 1)

	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)

	go func() {
		received <- <-signals

		cancel()
	}()

	code := app.Run(ctx, os.Args[1:], version(), app.Streams{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr})

	select {
	case got := <-received:
		if number, ok := got.(syscall.Signal); ok {
			code = signalBase + int(number)
		}
	default:
	}

	os.Exit(code)
}

// version returns the tag the program was built from.
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}

	return info.Main.Version
}
