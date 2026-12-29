// Package app is the command line of zonewant: it reads the arguments, runs
// the work and turns the result into output and an exit code.
package app

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/discover"
	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/plan"
	"github.com/umpty/zonewant/internal/render"
	"github.com/umpty/zonewant/internal/rules"
	"github.com/umpty/zonewant/internal/zonefile"
)

// The exit codes.
const (
	ExitEqual     = 0
	ExitDifferent = 1
	ExitUsage     = 2
	ExitUnchecked = 3
)

const (
	maxRulesBytes = 1 << 20
	announceAfter = 10 * time.Second
	udpTries      = 2
)

// Streams are the files the program reads and writes.
type Streams struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// say writes a line of diagnosis. When stderr cannot be written there is
// nobody left to tell.
func (streams Streams) sayf(format string, args ...any) {
	_, err := fmt.Fprintf(streams.Stderr, format+"\n", args...)
	discard(err)
}

func discard(_ error) {}

// Run runs the program with the arguments after its name and returns the exit
// code.
func Run(ctx context.Context, arguments []string, version string, streams Streams) int {
	if len(arguments) == 0 {
		return usageError(streams, "no command")
	}

	command, rest := arguments[0], arguments[1:]

	switch command {
	case commandCheck:
		return runCheck(ctx, rest, streams)
	case commandImport:
		return runImport(ctx, rest, streams)
	case "completions":
		return runCompletions(rest, streams)
	case "man":
		return printAll(streams, manual(version))
	case "help", "--help", "-h":
		return printAll(streams, help(rest))
	case "--version":
		return printAll(streams, "zonewant "+version+"\n")
	default:
		return usageError(streams, fmt.Sprintf("unknown command %q%s", command, suggestion(command)))
	}
}

func printAll(streams Streams, text string) int {
	if _, err := io.WriteString(streams.Stdout, text); err != nil && !closedPipe(err) {
		return fail(streams, err)
	}

	return ExitEqual
}

// fail says what went wrong and returns the exit code that belongs to it.
func fail(streams Streams, err error) int {
	switch {
	case closedPipe(err):
		return ExitUnchecked
	case errors.Is(err, errUsage):
		return usageError(streams, err.Error())
	default:
		streams.sayf("zonewant: %s", render.SafeLines(err.Error()))

		return ExitUnchecked
	}
}

// refuse answers a failed parse of the arguments of a command.
func refuse(streams Streams, command string, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return printAll(streams, help([]string{command}))
	}

	return fail(streams, err)
}

func usageError(streams Streams, message string) int {
	streams.sayf("zonewant: %s\n%s", render.Safe(strings.TrimPrefix(message, errUsage.Error()+": ")), strings.TrimSuffix(usageLines, "\n"))

	return ExitUsage
}

// closedPipe reports whether err says that the reader of the output is gone.
// On Unix the runtime ends the program with SIGPIPE before a write returns.
func closedPipe(err error) bool {
	const brokenPipe, noData = syscall.Errno(109), syscall.Errno(232)

	return runtime.GOOS == "windows" && (errors.Is(err, brokenPipe) || errors.Is(err, noData))
}

func suggestion(command string) string {
	for _, known := range []string{commandCheck, commandImport, "completions", "man", "help"} {
		if len(command) > 1 && strings.HasPrefix(known, command[:2]) {
			return ", did you mean " + known + "?"
		}
	}

	return ""
}

func readLimited(stdin io.Reader, path string, limit int64) ([]byte, error) {
	source := stdin

	if path != "-" {
		file, err := os.Open(path) //nolint:gosec // the user names the file
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}

		defer func() { discard(file.Close()) }()

		source = file
	}

	data, err := io.ReadAll(io.LimitReader(source, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	if int64(len(data)) > limit {
		return nil, fmt.Errorf("read %s: %w", path, zonefile.ErrTooLarge)
	}

	return data, nil
}

func family(settings *options) discover.Family {
	switch {
	case settings.onlyIPv4:
		return discover.IPv4
	case settings.onlyIPv6:
		return discover.IPv6
	default:
		return discover.Both
	}
}

func base(settings *options) (check.Base, error) {
	servers, err := addresses(settings.servers, "server")
	if err != nil {
		return check.Base{}, err
	}

	roots, err := addresses(settings.roots, "root")
	if err != nil {
		return check.Base{}, err
	}

	if len(roots) == 0 {
		roots = discover.RootServers()
	}

	servers = filter(servers, family(settings))
	if len(servers) == 0 && len(settings.servers) > 0 {
		return check.Base{}, fmt.Errorf("%w: no address is left after --only-ipv4 or --only-ipv6", errUsage)
	}

	client := &dnsio.Client{Timeout: settings.timeout}

	return check.Base{
		Progress: settings.progress,
		Announce: settings.announce,
		Client:   client,
		Resolver: &discover.Resolver{Client: client, Roots: roots, Family: family(settings)},
		Servers:  servers,
		Family:   family(settings),
		Rate:     settings.rate,
		Canary:   check.CanaryAddress(),
	}, nil
}

func filter(servers []netip.AddrPort, wanted discover.Family) []netip.AddrPort {
	var out []netip.AddrPort

	for _, server := range servers {
		if wanted.Allows(server.Addr()) {
			out = append(out, server)
		}
	}

	return out
}

func readRules(settings *options, streams Streams, origin string) (*rules.Set, error) {
	set := rules.New(origin)

	for _, line := range settings.ignore {
		if err := set.Add(line); err != nil {
			return nil, fmt.Errorf("--ignore: %w", err)
		}
	}

	if settings.ignoreFile == "" {
		return set, nil
	}

	data, err := readLimited(streams.Stdin, settings.ignoreFile, maxRulesBytes)
	if err != nil {
		return nil, err
	}

	if err := set.Read(strings.NewReader(string(data))); err != nil {
		return nil, fmt.Errorf("%s: %w", settings.ignoreFile, err)
	}

	return set, nil
}

func runCheck(ctx context.Context, arguments []string, streams Streams) int {
	settings, positional, err := parse(commandCheck, arguments)
	if err != nil {
		return refuse(streams, commandCheck, err)
	}

	if len(positional) != 1 {
		return usageError(streams, "check takes one zone file")
	}

	ctx, cancel := withLimit(ctx, settings)
	defer cancel()

	settings.announce = announce(streams, settings)

	var wipe func()

	settings.progress, wipe = progress(streams)
	if settings.quiet {
		settings.progress = nil
	}

	config, err := prepare(settings, positional[0], streams)
	if err != nil {
		return fail(streams, err)
	}

	result, err := check.Run(ctx, config)

	wipe()

	if err != nil {
		return explain(streams, err)
	}

	return report(streams, settings, result)
}

func prepare(settings *options, path string, streams Streams) (*check.Config, error) {
	config, err := base(settings)
	if err != nil {
		return nil, err
	}

	data, err := readLimited(streams.Stdin, path, zonefile.MaxBytes)
	if err != nil {
		return nil, err
	}

	origin, err := zonefile.Origin(data, path, settings.origin)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	zone, err := zonefile.Parse(data, path, origin)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	set, err := readRules(settings, streams, origin)
	if err != nil {
		return nil, err
	}

	return &check.Config{Base: config, Zone: zone, Rules: set}, nil
}

// progress returns a function that shows how far the questions are, on the
// line of the terminal, or nil when stderr is not a terminal.
func progress(streams Streams) (show func(done, total int), wipe func()) {
	file, ok := streams.Stderr.(*os.File)
	if !ok {
		return nil, func() {}
	}

	if info, err := file.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return nil, func() {}
	}

	shown := false

	show = func(done, total int) {
		shown = true

		_, err := fmt.Fprintf(file, "\r%d of %d questions answered", done, total)
		discard(err)
	}

	wipe = func() {
		if shown {
			_, err := file.WriteString("\r\x1b[2K")
			discard(err)
		}
	}

	return show, wipe
}

func report(streams Streams, settings *options, result *check.Result) int {
	options := render.Options{ShowTXT: settings.showTXT, Quiet: settings.quiet}
	write := render.Text

	if settings.json {
		write = render.JSON
	}

	out := bufio.NewWriter(streams.Stdout)
	if err := errors.Join(write(out, result, options), out.Flush()); err != nil && !closedPipe(err) {
		return fail(streams, err)
	}

	return exitCode(result.Verdict)
}

func withLimit(ctx context.Context, settings *options) (context.Context, context.CancelFunc) {
	if settings.maxTime <= 0 {
		return ctx, func() {}
	}

	return context.WithTimeout(ctx, settings.maxTime)
}

// announce says how many questions are coming and how long they take, from the
// pace that was asked for and the time that the first replies took, when that
// is long.
func announce(streams Streams, settings *options) func(questions, servers, workers int, slowest time.Duration) {
	return func(questions, servers, workers int, slowest time.Duration) {
		estimate := plan.Estimate(questions, settings.rate, workers, slowest)
		silent := plan.SilentType(settings.timeout, workers, check.GiveUpAfter(), udpTries)

		if estimate < announceAfter {
			return
		}

		streams.sayf("zonewant: %d questions for each of %d servers, about %s at %d a second and %s a reply", questions, servers, estimate.Round(time.Second), settings.rate, slowest.Round(time.Millisecond))

		streams.sayf("zonewant: a type that a server gives no answer for costs at most about %s more, and then it is not asked of that server any more", silent.Round(time.Second))

		slow := plan.SlowType(check.DefaultTypeBudget, settings.timeout, workers, udpTries)

		streams.sayf("zonewant: a type that a server refuses or answers slowly is not asked of that server any more after %s of waiting in total, which costs at most about %s of the run", check.DefaultTypeBudget, slow.Round(time.Second))

		if !plan.Fits(estimate, settings.maxTime) {
			streams.sayf("zonewant: that is more than --max-time %s: the run will stop before it is done, and nothing is compared. Raise --max-time or --rate", settings.maxTime)
		}
	}
}

func exitCode(verdict check.Verdict) int {
	switch verdict {
	case check.Equal:
		return ExitEqual
	case check.Different:
		return ExitDifferent
	case check.NotChecked:
		return ExitUnchecked
	}

	return ExitUnchecked
}

func explain(streams Streams, err error) int {
	switch {
	case errors.Is(err, discover.ErrIntercepted):
		streams.sayf("zonewant: no verdict: this network answers DNS questions in the place of the name servers, so the name servers of the zone could not be found: %s", render.Safe(err.Error()))

		return ExitUnchecked
	case errors.Is(err, context.DeadlineExceeded):
		streams.sayf("zonewant: stopped: the time for the whole run (--max-time) was used up, nothing is compared")

		return ExitUnchecked
	case errors.Is(err, context.Canceled):
		streams.sayf("zonewant: stopped")

		return ExitUnchecked
	default:
		return fail(streams, err)
	}
}
