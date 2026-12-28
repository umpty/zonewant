//go:build unix

package main_test

import (
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/umpty/zonewant/internal/dnstest"
)

func TestStopsOnInterruptAndTermination(t *testing.T) {
	t.Parallel()

	binary := build(t)

	for _, test := range []struct {
		signal syscall.Signal
		want   int
	}{{syscall.SIGINT, 130}, {syscall.SIGTERM, 143}} {
		t.Run(test.signal.String(), func(t *testing.T) {
			t.Parallel()

			silent := dnstest.Start(t, "example.test.", header+body, dnstest.Drop)

			var stdout, stderr strings.Builder

			command := exec.CommandContext(t.Context(), binary, "check", zoneFile(t, header+body), "--server", silent.Addr.String(), "--timeout", "30s")
			command.Stdout = &stdout
			command.Stderr = &stderr

			if err := command.Start(); err != nil {
				t.Fatalf("start: %v", err)
			}

			for silent.Questions() == 0 {
				time.Sleep(10 * time.Millisecond)
			}

			started := time.Now()
			if err := command.Process.Signal(test.signal); err != nil {
				t.Fatalf("signal: %v", err)
			}

			code := exitCode(t, command.Wait())
			if code != test.want || time.Since(started) > 10*time.Second || stdout.String() != "" {
				t.Errorf("exit code = %d after %v, want %d at once; stdout %q, stderr %q", code, time.Since(started), test.want, stdout.String(), stderr.String())
			}
		})
	}
}
