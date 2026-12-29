package main_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/umpty/zonewant/internal/dnstest"
)

const (
	delegations = "@ SOA ns1 host 1 3600 600 86400 300\n" + "@ NS ns1\n" + "ns1 A 127.0.0.1\n" + "www A 192.0.2.1\n" +
		"in1 NS ns.in1\n" + "ns.in1 A 192.0.2.11\n" + "ns.in1 AAAA fd00::11\n" +
		"dev NS dns9\n" + "dns9 A 192.0.2.99\n" + "dns9 AAAA fd00::99\n" +
		"in NS ns.in\n" + "ns.in A 192.0.2.77\n" + "ns.in AAAA fd00::77\n" + "sib NS ns.in\n" +
		"mix NS ns.mix\n" + "mix NS dns9\n" + "ns.mix A 192.0.2.13\n" + "ext NS ns.other.test.\n"
	device   = "dev"
	sibling  = "sib"
	previous = "v0.1.0"
	windows  = "windows"
)

func program(t *testing.T, directory, binary string, environment []string, arguments ...string) string {
	t.Helper()

	command := exec.CommandContext(t.Context(), "go", arguments...)
	command.Dir = directory
	command.Env = append(os.Environ(), environment...)

	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(arguments, " "), err, output)
	}

	return filepath.Join(directory, binary+suffix())
}

func suffix() string {
	if runtime.GOOS == windows {
		return ".exe"
	}

	return ""
}

func importOf(t *testing.T, binary string, arguments []string) outcome {
	t.Helper()

	var stdout, stderr bytes.Buffer

	command := exec.CommandContext(t.Context(), binary, arguments...)
	command.Stdout = &stdout
	command.Stderr = &stderr

	err := command.Run()
	code := 0

	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("%s: %v", binary, err)
	}

	return outcome{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func without(text, line string) string {
	return strings.Replace(text, line+"\n", "", 1)
}

func TestImportGivesTheSameAsTheFirstRelease(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	newDirectory, oldDirectory := filepath.Join(directory, "new"), filepath.Join(directory, "old")

	for _, each := range []string{newDirectory, oldDirectory} {
		if err := os.Mkdir(each, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	source, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}

	_ = program(t, source, "zonewant", nil, "build", "-o", filepath.Join(newDirectory, "zonewant"+suffix()), ".")
	current := filepath.Join(newDirectory, "zonewant"+suffix())
	old := program(t, oldDirectory, "zonewant", []string{"GOBIN=" + oldDirectory}, "install", "github.com/umpty/zonewant/cmd/zonewant@"+previous)

	variants := map[string]string{
		"equal":              delegations,
		"another address":    strings.Replace(delegations, "dns9 A 192.0.2.99", "dns9 A 192.0.2.98", 1),
		"no AAAA":            without(delegations, "dns9 AAAA fd00::99"),
		"no A":               without(delegations, "dns9 A 192.0.2.99"),
		"no address at all":  without(without(delegations, "dns9 A 192.0.2.99"), "dns9 AAAA fd00::99"),
		"no AAAA of ns.in":   without(delegations, "ns.in AAAA fd00::77"),
		"another name":       strings.Replace(delegations, "dev NS dns9", "dev NS dns8\n"+"dns8 A 192.0.2.99", 1),
		"another glue":       strings.Replace(delegations, "ns.in1 A 192.0.2.11", "ns.in1 A 192.0.2.10", 1),
		"another serial":     strings.Replace(delegations, "host 1 ", "host 2 ", 1),
		"no AAAA of ns.in1":  without(delegations, "ns.in1 AAAA fd00::11"),
		"no address of mix":  without(delegations, "ns.mix A 192.0.2.13"),
		"name server of dev": without(delegations, "dev NS dns9"),
	}

	lists := [][]string{{device}, {device, "dns9"}, {sibling}, {sibling, "in"}, {"mix"}, {"ext", "in1", wwwName}, {"in1", "in", device, sibling, "mix", "ext", wwwName, "dns9"}}

	for name, variant := range variants {
		for _, list := range lists {
			t.Run(name+" "+strings.Join(list, " "), func(t *testing.T) {
				t.Parallel()

				one := dnstest.Start(t, "example.test.", delegations, dnstest.Normal)
				two := dnstest.Start(t, "example.test.", variant, dnstest.Normal)

				for _, order := range [][]*dnstest.Server{{one, two}, {two, one}} {
					arguments := append([]string{importCmd, zoneName}, list...)
					for _, server := range order {
						arguments = append(arguments, "--server", server.Addr.String())
					}

					got, want := importOf(t, current, arguments), importOf(t, old, arguments)
					if got != want {
						t.Errorf("order %v: now %+v, %s %+v", order[0].Addr, got, previous, want)
					}
				}
			})
		}
	}
}
