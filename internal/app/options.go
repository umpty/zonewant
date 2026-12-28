package app

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	fileArgument  = "FILE"
	commandCheck  = "check"
	commandImport = "import"
	bothCommands  = "check import"

	defaultTimeout = 2 * time.Second
	minTimeout     = 100 * time.Millisecond
	maxTimeout     = time.Minute
	defaultPort    = 53
	defaultRate    = 100
	defaultMaxTime = 30 * time.Minute
	maxMaxTime     = 24 * time.Hour
	maxRate        = 100000
)

var (
	errUsage   = errors.New("wrong usage")
	errAddress = errors.New("is not an IP address with an optional port")
)

type list []string

func (values *list) String() string { return strings.Join(*values, ",") }

func (values *list) Set(value string) error {
	*values = append(*values, value)

	return nil
}

type options struct {
	origin     string
	servers    list
	roots      list
	ignore     list
	ignoreFile string
	namesFile  string
	json       bool
	quiet      bool
	showTXT    bool
	timeout    time.Duration
	onlyIPv4   bool
	onlyIPv6   bool
	rate       int
	maxTime    time.Duration
	progress   func(done, total int)
	announce   func(questions, servers, workers int, slowest time.Duration)
}

type definition struct {
	name     string
	argument string
	help     string
	commands string
	bind     func(settings *options, flags *flag.FlagSet, name, help string)
}

func text(target func(*options) *string) func(*options, *flag.FlagSet, string, string) {
	return func(settings *options, flags *flag.FlagSet, name, help string) {
		flags.StringVar(target(settings), name, "", help)
	}
}

func many(target func(*options) *list) func(*options, *flag.FlagSet, string, string) {
	return func(settings *options, flags *flag.FlagSet, name, help string) {
		flags.Var(target(settings), name, help)
	}
}

func toggle(target func(*options) *bool) func(*options, *flag.FlagSet, string, string) {
	return func(settings *options, flags *flag.FlagSet, name, help string) {
		flags.BoolVar(target(settings), name, false, help)
	}
}

func definitions() []definition {
	return []definition{
		{"origin", "NAME", "the zone, when the file does not say", commandCheck, text(func(o *options) *string { return &o.origin })},
		{"server", "ADDRESS", "ask this server instead of looking up the name servers, can be repeated", bothCommands, many(func(o *options) *list { return &o.servers })},
		{"root", "ADDRESS", "start looking up from this server instead of a root server, can be repeated", bothCommands, many(func(o *options) *list { return &o.roots })},
		{"ignore", "RULE", "leave out NAME, NAME TYPE, or ask only that a type exists with 'any NAME TYPE', can be repeated", commandCheck, many(func(o *options) *list { return &o.ignore })},
		{"ignore-file", fileArgument, "read rules from a file, one per line", commandCheck, text(func(o *options) *string { return &o.ignoreFile })},
		{"names-file", fileArgument, "read the names to ask for from a file, one per line", commandImport, text(func(o *options) *string { return &o.namesFile })},
		{"json", "", "write JSON", commandCheck, toggle(func(o *options) *bool { return &o.json })},
		{"quiet", "", "leave out the lines that only say what was asked", commandCheck, toggle(func(o *options) *bool { return &o.quiet })},
		{"show-txt", "", "show TXT values in full", commandCheck, toggle(func(o *options) *bool { return &o.showTXT })},
		{"timeout", "DURATION", "time to wait for one reply, from 100ms to 1m (default 2s)", bothCommands, func(o *options, flags *flag.FlagSet, name, help string) {
			flags.DurationVar(&o.timeout, name, defaultTimeout, help)
		}},
		{"rate", "N", "questions a second for one name server, 0 for no limit (default 100)", bothCommands, func(o *options, flags *flag.FlagSet, name, help string) {
			flags.IntVar(&o.rate, name, defaultRate, help)
		}},
		{"max-time", "DURATION", "time for the whole run, 30m unless told otherwise, 0 for no limit", bothCommands, func(o *options, flags *flag.FlagSet, name, help string) {
			flags.DurationVar(&o.maxTime, name, defaultMaxTime, help)
		}},
		{"only-ipv4", "", "use IPv4 addresses only", bothCommands, toggle(func(o *options) *bool { return &o.onlyIPv4 })},
		{"only-ipv6", "", "use IPv6 addresses only", bothCommands, toggle(func(o *options) *bool { return &o.onlyIPv6 })},
	}
}

func (each definition) applies(command string) bool {
	return slices.Contains(strings.Fields(each.commands), command)
}

func newFlags(command string, settings *options) *flag.FlagSet {
	flags := flag.NewFlagSet("zonewant "+command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	for _, each := range definitions() {
		if each.applies(command) {
			each.bind(settings, flags, each.name, each.help)
		}
	}

	return flags
}

// parse reads the options and the positional arguments of a command.
func parse(command string, arguments []string) (*options, []string, error) {
	settings := &options{timeout: defaultTimeout, rate: defaultRate, maxTime: defaultMaxTime}

	positional, err := parseArguments(newFlags(command, settings), arguments)
	if err != nil {
		return nil, nil, err
	}

	if err := settings.check(); err != nil {
		return nil, nil, err
	}

	return settings, positional, nil
}

// parseArguments reads options and positional arguments in any order. What
// follows a lone -- is positional.
func parseArguments(flags *flag.FlagSet, arguments []string) ([]string, error) {
	var positional, tail []string

	if cut := slices.Index(arguments, "--"); cut >= 0 {
		tail = arguments[cut+1:]
		arguments = arguments[:cut]
	}

	for len(arguments) > 0 {
		if err := flags.Parse(arguments); err != nil {
			return nil, fmt.Errorf("%w: %w", errUsage, err)
		}

		rest := flags.Args()
		if len(rest) == 0 {
			break
		}

		positional = append(positional, rest[0])
		arguments = rest[1:]
	}

	return append(positional, tail...), nil
}

func (settings *options) check() error {
	if settings.timeout < minTimeout || settings.timeout > maxTimeout {
		return fmt.Errorf("%w: --timeout %s is not between %s and %s", errUsage, settings.timeout, minTimeout, maxTimeout)
	}

	if settings.maxTime < 0 || settings.maxTime > maxMaxTime {
		return fmt.Errorf("%w: --max-time %s is not between 0 and %s", errUsage, settings.maxTime, maxMaxTime)
	}

	if settings.rate < 0 || settings.rate > maxRate {
		return fmt.Errorf("%w: --rate %d is not between 0 and %d", errUsage, settings.rate, maxRate)
	}

	if settings.onlyIPv4 && settings.onlyIPv6 {
		return fmt.Errorf("%w: --only-ipv4 and --only-ipv6 exclude each other", errUsage)
	}

	return nil
}

func addresses(texts []string, flagName string) ([]netip.AddrPort, error) {
	out := make([]netip.AddrPort, 0, len(texts))

	for _, text := range texts {
		if pair, err := netip.ParseAddrPort(text); err == nil {
			out = append(out, pair)

			continue
		}

		addr, err := netip.ParseAddr(strings.Trim(text, "[]"))
		if err != nil {
			return nil, fmt.Errorf("%w: --%s %q %w", errUsage, flagName, text, errAddress)
		}

		out = append(out, netip.AddrPortFrom(addr, defaultPort))
	}

	return out, nil
}
