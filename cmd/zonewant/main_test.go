package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/umpty/zonewant/internal/dnstest"
)

// One program at a time: they all write their coverage to the same file, and two at once get in each other's way.
//
//nolint:gochecknoglobals // it guards a directory that all tests share
var coverage sync.Mutex

const (
	check       = "check"
	importCmd   = "import"
	completions = "completions"
	aZone       = "a.zone"
	zoneName    = "example.test"
	onlyIPv4    = "--only-ipv4"
	ignoreFlag  = "--ignore"
	wwwName     = "www"
)

const header = `
$ORIGIN example.test.
@ SOA ns1 host 1 3600 600 86400 300
@ NS ns1
@ NS ns2
ns1 A 127.0.0.1
ns2 A 127.0.0.1
`

const body = `
@ MX 10 mail
@ TXT "v=spf1 include:a.example.test ~all"
www A 192.0.2.10
www A 192.0.2.11
mail A 192.0.2.20
`

type outcome struct {
	stdout, stderr string
	code           int
}

func execute(t *testing.T, binary, stdin string, arguments ...string) outcome {
	t.Helper()

	var stdout, stderr bytes.Buffer

	command := exec.CommandContext(t.Context(), binary, arguments...)
	command.Stdin = strings.NewReader(stdin)
	command.Stdout = &stdout
	command.Stderr = &stderr

	code := exitCode(t, run(command))

	return outcome{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func write(t *testing.T, name, text string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}

	return path
}

func zoneFile(t *testing.T, text string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "example.test.zone")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}

	return path
}

func TestAnswersArguments(t *testing.T) {
	t.Parallel()

	binary := build(t)

	for _, test := range []struct {
		name      string
		arguments []string
		code      int
		stdout    string
		stderr    string
	}{
		{name: "help", arguments: []string{"--help"}, stdout: "usage: zonewant check"},
		{name: "short help", arguments: []string{"-h"}, stdout: "Exit codes:"},
		{name: "help of a command", arguments: []string{"help", check}, stdout: "--ignore-file FILE"},
		{name: "help option of a command", arguments: []string{check, "--help"}, stdout: "--show-txt"},
		{name: "version", arguments: []string{"--version"}, stdout: "zonewant "},
		{name: "no command", code: 2, stderr: "no command"},
		{name: "unknown command", arguments: []string{"cheq"}, code: 2, stderr: "did you mean check"},
		{name: "unknown option", arguments: []string{check, "--unknown", "x.zone"}, code: 2, stderr: "usage: zonewant check"},
		{name: "no file", arguments: []string{check}, code: 2, stderr: "check takes one zone file"},
		{name: "two files", arguments: []string{check, aZone, "b.zone"}, code: 2, stderr: "check takes one zone file"},
		{name: "bad timeout", arguments: []string{check, "--timeout", "1ms", aZone}, code: 2, stderr: "--timeout"},
		{name: "bad rate", arguments: []string{check, "--rate", "-1", aZone}, code: 2, stderr: "--rate"},
		{name: "both families", arguments: []string{check, onlyIPv4, "--only-ipv6", aZone}, code: 2, stderr: "exclude each other"},
		{name: "server needs an address", arguments: []string{check, "--server", "ns1.example.net", aZone}, code: 2, stderr: "is not an IP address"},
		{name: "import needs a domain", arguments: []string{importCmd}, code: 2, stderr: "import takes a domain"},
		{name: "missing file", arguments: []string{check, "/nonexistent/example.test.zone"}, code: 3, stderr: "read /nonexistent"},
		{name: "man", arguments: []string{"man"}, stdout: ".TH ZONEWANT"},
		{name: completions, arguments: []string{completions, "bash"}, stdout: "complete -F _zonewant"},
		{name: "completions zsh", arguments: []string{completions, "zsh"}, stdout: "#compdef"},
		{name: "completions fish", arguments: []string{completions, "fish"}, stdout: "complete -c zonewant"},
		{name: "completions of another shell", arguments: []string{completions, "tcsh"}, code: 2, stderr: "unknown shell"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := execute(t, binary, "", test.arguments...)
			if got.code != test.code {
				t.Errorf("exit code = %d, want %d\nstderr: %s", got.code, test.code, got.stderr)
			}

			expect(t, "stdout", got.stdout, test.stdout)
			expect(t, "stderr", got.stderr, test.stderr)
		})
	}
}

func TestRefusesIncludeAndOutsideNames(t *testing.T) {
	t.Parallel()

	binary := build(t)

	for name, text := range map[string]string{
		"include": "$INCLUDE /etc/hosts\n",
		"outside": "www.other.org. A 192.0.2.1\n",
		"syntax":  "www A not-an-address\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := execute(t, binary, "", check, zoneFile(t, text), "--server", "127.0.0.1:9")
			if got.code != 3 || got.stdout != "" || !strings.Contains(got.stderr, "zonewant: ") {
				t.Errorf("outcome = %+v", got)
			}
		})
	}
}

func servers(t *testing.T, texts ...string) []string {
	t.Helper()

	arguments := make([]string, 0, 2*len(texts))

	for _, text := range texts {
		arguments = append(arguments, "--server", dnstest.Start(t, "example.test.", text, dnstest.Normal).Addr.String())
	}

	return arguments
}

func TestEqualExitsZero(t *testing.T) {
	t.Parallel()

	binary := build(t)
	file := zoneFile(t, header+body)
	got := execute(t, binary, "", append([]string{check, file}, servers(t, header+body, header+body)...)...)

	if got.code != 0 || got.stderr != "" {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stdout", got.stdout, "9 of 9 records as they should be. 2 name servers answered.")
	expect(t, "stdout", got.stdout, "Records that are not in the file can only be found by name.")
	expect(t, "stdout", got.stdout, "the TTL of every record")
}

func TestDifferenceExitsOneAndNamesTheServer(t *testing.T) {
	t.Parallel()

	binary := build(t)
	stale := strings.Replace(header+body, "www A 192.0.2.11\n", "", 1)
	stale = strings.Replace(stale, "@ MX 10 mail", "@ MX 10 old.mail.test.", 1) + "@ TXT \"google-site-verification=ABCDEFGHIJKLMNOP\"\n"
	arguments := append([]string{check, zoneFile(t, header+body)}, servers(t, header+body, stale)...)
	got := execute(t, binary, "", arguments...)

	if got.code != 1 {
		t.Fatalf("outcome = %+v", got)
	}

	for _, want := range []string{
		"www  A    missing 192.0.2.11 on 127.0.0.1:",
		"(1 of 2 servers)",
		"@    MX   have 10 old.mail.test.   want 10 mail.example.test. on",
		`@    TXT  extra "google-site-verification=..." #`,
		"(not in file)",
		"7 of 9 records as they should be, 2 differ. 2 name servers answered.",
	} {
		expect(t, "stdout", got.stdout, want)
	}

	if strings.Contains(got.stdout, "ABCDEFGHIJKLMNOP") {
		t.Errorf("a TXT value was printed in full:\n%s", got.stdout)
	}
}

func TestShowTXTPrintsFullValues(t *testing.T) {
	t.Parallel()

	binary := build(t)
	live := header + body + "@ TXT \"google-site-verification=ABCDEFGHIJKLMNOP\"\n"
	arguments := append([]string{check, "--show-txt", zoneFile(t, header+body)}, servers(t, live)...)
	got := execute(t, binary, "", arguments...)

	expect(t, "stdout", got.stdout, `"google-site-verification=ABCDEFGHIJKLMNOP"`)
}

func TestSilentServerExitsThree(t *testing.T) {
	t.Parallel()

	binary := build(t)
	silent := dnstest.Start(t, "example.test.", header+body, dnstest.Drop)
	good := dnstest.Start(t, "example.test.", header+body, dnstest.Normal)

	got := execute(t, binary, "", check, zoneFile(t, header+body),
		"--server", good.Addr.String(), "--server", silent.Addr.String(), "--timeout", "1s")

	if got.code != 3 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stdout", got.stdout, "not checked: "+silent.Addr.String()+": no answer within 1s")
	expect(t, "stdout", got.stdout, "9 not checked")

	if strings.Contains(got.stdout, "9 of 9 records as they should be.") {
		t.Errorf("says that everything is as it should be:\n%s", got.stdout)
	}
}

func TestACacheGivesNoVerdict(t *testing.T) {
	t.Parallel()

	binary := build(t)
	stale := strings.Replace(header+body, "www A 192.0.2.11\n", "", 1)
	cache := dnstest.Start(t, "example.test.", stale, dnstest.Cache)

	got := execute(t, binary, "", check, zoneFile(t, header+body), "--server", cache.Addr.String())
	if got.code != 3 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stdout", got.stdout, "is not an authoritative name server")

	if strings.Contains(got.stdout, "missing") {
		t.Errorf("a difference was reported on answers of a cache:\n%s", got.stdout)
	}
}

func TestJSON(t *testing.T) {
	t.Parallel()

	binary := build(t)
	stale := strings.Replace(header+body, "www A 192.0.2.11\n", "", 1)
	arguments := append([]string{check, "--json", zoneFile(t, header+body)}, servers(t, header+body, stale)...)
	got := execute(t, binary, "", arguments...)

	if got.code != 1 {
		t.Fatalf("outcome = %+v", got)
	}

	var document jsonDocument

	if err := json.Unmarshal([]byte(got.stdout), &document); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, got.stdout)
	}

	if document.Result != "different" || len(document.Findings) != 1 || document.Findings[0].Kind != "missing" ||
		document.Findings[0].Missing[0].Text != "192.0.2.11" || document.Findings[0].All || document.Extras == "" {
		t.Errorf("document = %+v", document)
	}
}

func TestImportThenCheckFindsNoDifference(t *testing.T) {
	t.Parallel()

	binary := build(t)
	live := header + body + "_dmarc TXT \"v=DMARC1; p=none\"\nalias CNAME www\n"
	arguments := servers(t, live, live)

	imported := execute(t, binary, "", append([]string{importCmd, zoneName, wwwName, "mail", "_dmarc", "alias", "absent"}, arguments...)...)
	if imported.code != 0 {
		t.Fatalf("import = %+v", imported)
	}

	expect(t, "zone file", imported.stdout, "$ORIGIN example.test.")
	expect(t, "zone file", imported.stdout, "www.example.test.")
	expect(t, "zone file", imported.stdout, "ns1.example.test.\t300\tIN\tA\t127.0.0.1")
	expect(t, "zone file", imported.stdout, `"v=DMARC1; p=none"`)

	file := zoneFile(t, imported.stdout)

	got := execute(t, binary, "", append([]string{check, file}, arguments...)...)
	if got.code != 0 {
		t.Errorf("check after import = %+v", got)
	}
}

func TestImportReportsServersThatDisagree(t *testing.T) {
	t.Parallel()

	binary := build(t)
	stale := strings.Replace(header+body, "www A 192.0.2.11\n", "", 1)
	got := execute(t, binary, "", append([]string{importCmd, zoneName, wwwName, "mail"}, servers(t, header+body, stale)...)...)

	if got.code != 1 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stderr", got.stderr, "not written, the name servers answer differently: www A")

	if strings.Contains(got.stdout, "www.example.test.") {
		t.Errorf("a record the servers disagree on was written:\n%s", got.stdout)
	}
}

func TestReadsZoneFileFromStandardInput(t *testing.T) {
	t.Parallel()

	binary := build(t)
	arguments := append([]string{check, "-", "--origin", zoneName}, servers(t, header+body)...)

	if got := execute(t, binary, header+body, arguments...); got.code != 0 {
		t.Errorf("outcome = %+v", got)
	}
}

func TestStopsQuietlyWhenOutputIsClosed(t *testing.T) {
	t.Parallel()

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}

	t.Cleanup(func() { closeFile(t, writer) })
	closeFile(t, reader)

	var stderr strings.Builder

	command := exec.CommandContext(t.Context(), build(t), "--help")
	command.Stdout = writer
	command.Stderr = &stderr

	err = run(command)
	if runtime.GOOS == "windows" {
		if err != nil {
			t.Errorf("run: %v, want success", err)
		}
	} else if !killedBy(err, syscall.SIGPIPE) {
		t.Errorf("run: %v, want %v", err, syscall.SIGPIPE)
	}

	expect(t, "stderr", stderr.String(), "")
}

func run(command *exec.Cmd) error {
	coverage.Lock()
	defer coverage.Unlock()

	if err := command.Run(); err != nil {
		return fmt.Errorf("%s: %w", command.Path, err)
	}

	return nil
}

func expect(t *testing.T, stream, got, want string) {
	t.Helper()

	if want == "" && got != "" || !strings.Contains(got, want) {
		t.Errorf("%s = %q, want %q", stream, got, want)
	}
}

func exitCode(t *testing.T, err error) int {
	t.Helper()

	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return exit.ExitCode()
	}

	if err != nil {
		t.Fatalf("run: %v", err)
	}

	return 0
}

func killedBy(err error, signal syscall.Signal) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}

	status, ok := exit.Sys().(syscall.WaitStatus)

	return ok && status.Signaled() && status.Signal() == signal
}

func closeFile(t *testing.T, file *os.File) {
	t.Helper()

	if err := file.Close(); err != nil {
		t.Errorf("close %s: %v", file.Name(), err)
	}
}

func build(t *testing.T) string {
	t.Helper()

	binary := filepath.Join(t.TempDir(), "zonewant")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}

	arguments := []string{"build", "-o", binary}
	if os.Getenv("GOCOVERDIR") != "" {
		arguments = append(arguments, "-cover", "-covermode=atomic", "-tags", "covertest")
	}

	arguments = append(arguments, "github.com/umpty/zonewant/cmd/zonewant")

	if output, err := exec.CommandContext(t.Context(), "go", arguments...).CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}

	return binary
}

type jsonDocument struct {
	Zone     string        `json:"zone"`
	Result   string        `json:"result"`
	Findings []jsonFinding `json:"findings"`
	Records  jsonRecords   `json:"records"`
	Extras   string        `json:"extra_records"`
}

type jsonFinding struct {
	Kind    string      `json:"kind"`
	Name    string      `json:"name"`
	Servers []string    `json:"servers"`
	All     bool        `json:"on_all_servers"`
	Missing []jsonValue `json:"missing"`
}

type jsonValue struct {
	Text string `json:"text"`
}

type jsonRecords struct {
	Wanted   int `json:"wanted"`
	AsWanted int `json:"as_wanted"`
}

func TestIgnoreRulesFromOptionsAndFile(t *testing.T) {
	t.Parallel()

	binary := build(t)
	want := header + body + "_acme-challenge TXT \"mine\"\nextra A 192.0.2.77\n"
	live := strings.Replace(header+body, "www A 192.0.2.11\n", "", 1) + "_acme-challenge TXT \"theirs\"\n"
	arguments := append([]string{check, zoneFile(t, want)}, servers(t, live)...)

	if got := execute(t, binary, "", arguments...); got.code != 1 {
		t.Fatalf("without rules: %+v", got)
	}

	rules := write(t, "rules.txt", "# not ours\n_acme-challenge\nany extra A\nwww A ; moves around\n")
	arguments = append(arguments, "--ignore-file", rules)

	got := execute(t, binary, "", arguments...)
	if got.code != 1 || strings.Contains(findings(got.stdout), "_acme-challenge") || strings.Contains(findings(got.stdout), "www ") {
		t.Fatalf("with a file: %+v", got)
	}

	expect(t, "stdout", got.stdout, "extra  A")

	got = execute(t, binary, "", append(arguments, ignoreFlag, "any extra A")...)
	if got.code != 1 {
		t.Errorf("exists rule on a missing name = %+v", got)
	}
}

func TestIgnoreEverythingIsRefused(t *testing.T) {
	t.Parallel()

	binary := build(t)
	arguments := append([]string{check, zoneFile(t, header+body), ignoreFlag, "@"}, servers(t, header+body)...)
	got := execute(t, binary, "", arguments...)

	if got.code != 3 || !strings.Contains(got.stderr, "whole zone") {
		t.Errorf("outcome = %+v", got)
	}

	arguments = append([]string{check, zoneFile(t, header+body), "--ignore-file", write(t, "rules.txt", "a b c d\n")}, servers(t, header+body)...)
	if got := execute(t, binary, "", arguments...); got.code != 3 || !strings.Contains(got.stderr, "rules.txt") {
		t.Errorf("bad rules file = %+v", got)
	}
}

func TestOnlyOneFamily(t *testing.T) {
	t.Parallel()

	binary := build(t)
	file := zoneFile(t, header+body)
	arguments := servers(t, header+body)

	if got := execute(t, binary, "", append([]string{check, file, onlyIPv4}, arguments...)...); got.code != 0 {
		t.Errorf("only-ipv4 = %+v", got)
	}

	got := execute(t, binary, "", append([]string{check, file, "--only-ipv6"}, arguments...)...)
	if got.code != 2 || !strings.Contains(got.stderr, "no address is left") {
		t.Errorf("only-ipv6 = %+v", got)
	}
}

func TestQuietKeepsTheCaveats(t *testing.T) {
	t.Parallel()

	binary := build(t)
	arguments := append([]string{check, zoneFile(t, header+body), "--quiet"}, servers(t, header+body)...)
	got := execute(t, binary, "", arguments...)

	if got.code != 0 || strings.Contains(got.stdout, "records as they should be") {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stdout", got.stdout, "Records that are not in the file can only be found by name.")
}

func TestNoRootServerAnswers(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, "", check, zoneFile(t, header+body), "--root", "127.0.0.1:1", "--timeout", "1s")

	if got.code != 3 || got.stdout != "" || !strings.Contains(got.stderr, "no name server answered") {
		t.Errorf("outcome = %+v", got)
	}
}

func TestImportNamesFromFileAndWildcards(t *testing.T) {
	t.Parallel()

	binary := build(t)
	live := header + body + "* A 198.51.100.7\n"
	names := write(t, "names.txt", "# names\nwww\nother ; has nothing\n")
	got := execute(t, binary, "", append([]string{importCmd, zoneName, "--names-file", names}, servers(t, live)...)...)

	if got.code != 0 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "zone file", got.stdout, "www.example.test.")
	expect(t, "stderr", got.stderr, "same as the wildcard, written anyway: other A")
	expect(t, "stderr", got.stderr, "records from 1 name servers")
}

func TestImportRefusesNamesOutsideTheZone(t *testing.T) {
	t.Parallel()

	binary := build(t)

	for _, name := range []string{"www.other.org.", "bad..name"} {
		got := execute(t, binary, "", importCmd, zoneName, name, "--server", "127.0.0.1:9")
		if got.code != 3 || !strings.Contains(got.stderr, "is not a name inside the zone") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestImportReportsASilentServer(t *testing.T) {
	t.Parallel()

	binary := build(t)
	silent := dnstest.Start(t, "example.test.", header+body, dnstest.Drop)
	good := dnstest.Start(t, "example.test.", header+body, dnstest.Normal)

	got := execute(t, binary, "", importCmd, zoneName, wwwName, "--server", good.Addr.String(), "--server", silent.Addr.String(), "--timeout", "1s")
	if got.code != 3 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stderr", got.stderr, "not asked: "+silent.Addr.String())
}

func TestImportGivesNoVerdictOnACache(t *testing.T) {
	t.Parallel()

	binary := build(t)
	cache := dnstest.Start(t, "example.test.", header+body, dnstest.Cache)

	got := execute(t, binary, "", importCmd, zoneName, wwwName, "--server", cache.Addr.String())
	if got.code != 3 || strings.Contains(got.stdout, "www") {
		t.Errorf("outcome = %+v", got)
	}

	expect(t, "stderr", got.stderr, "no verdict")
}

func TestZoneFileTooLarge(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, strings.Repeat("a", 17<<20), check, "-", "--origin", zoneName, "--server", "127.0.0.1:9")

	if got.code != 3 || !strings.Contains(got.stderr, "too large") {
		t.Errorf("outcome = %+v", got)
	}
}

func TestMissingFinalDotIsAWarning(t *testing.T) {
	t.Parallel()

	binary := build(t)
	live := header + "@ MX 10 mail.example.test.example.test.\n"
	got := execute(t, binary, "", append([]string{check, zoneFile(t, header+"@ MX 10 mail.example.test\n")}, servers(t, live)...)...)

	if got.code != 0 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stdout", got.stdout, "warning: example.test. MX: the target mail.example.test.example.test. has the name of the zone twice")
}

func TestCompletionScriptsAreValid(t *testing.T) {
	t.Parallel()

	binary := build(t)

	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()

			path, err := exec.LookPath(shell)
			if err != nil {
				t.Skipf("no %s on this machine", shell)
			}

			script := execute(t, binary, "", completions, shell)
			if got := execute(t, path, script.stdout, "-n"); got.code != 0 {
				t.Errorf("%s -n = %+v", shell, got)
			}
		})
	}
}

func TestAddressesInOtherSpellings(t *testing.T) {
	t.Parallel()

	binary := build(t)

	for _, address := range []string{"::1", "[::1]:9", "127.0.0.1", "127.0.0.1:9"} {
		got := execute(t, binary, "", check, zoneFile(t, header+body), "--server", address, "--timeout", "1s")
		if got.code != 3 || !strings.Contains(got.stdout, "not checked: ") {
			t.Errorf("%s: %+v", address, got)
		}
	}
}

func TestAFileWithoutRecordsIsNotEqual(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, "", append([]string{check, zoneFile(t, "$ORIGIN example.test.\n@ SOA ns1 host 1 3600 600 86400 300\n")}, servers(t, header+body)...)...)

	if got.code != 3 {
		t.Errorf("outcome = %+v", got)
	}

	expect(t, "stdout", got.stdout, "not checked: the file holds no record to compare")
}

func TestEveryRecordLeftOutIsNotEqual(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, "", append([]string{check, zoneFile(t, "www A 192.0.2.1\n"), ignoreFlag, "www"}, servers(t, header+body)...)...)

	if got.code != 3 {
		t.Errorf("outcome = %+v", got)
	}
}

func TestOneFamilyIsSaid(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, "", append([]string{check, zoneFile(t, header+body), onlyIPv4}, servers(t, header+body)...)...)

	if got.code != 0 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stdout", got.stdout, "note: only IPv4 addresses were asked")
}

func TestTheSameServerTwiceIsAskedOnce(t *testing.T) {
	t.Parallel()

	binary := build(t)
	server := dnstest.Start(t, "example.test.", header+body, dnstest.Normal)
	got := execute(t, binary, "", check, zoneFile(t, header+body), "--server", server.Addr.String(), "--server", server.Addr.String())

	if got.code != 0 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stdout", got.stdout, "1 name server answered.")
}

func TestTooManyNames(t *testing.T) {
	t.Parallel()

	binary := build(t)
	names := write(t, "names.txt", strings.Repeat("a\n", 2001))
	got := execute(t, binary, "", importCmd, zoneName, "--names-file", names, "--server", "127.0.0.1:9")

	if got.code != 3 || !strings.Contains(got.stderr, "too large") {
		t.Errorf("outcome = %+v", got)
	}
}

func TestImportReportsAServerThatStopsAnswering(t *testing.T) {
	t.Parallel()

	binary := build(t)
	quitting := dnstest.Start(t, "example.test.", header+body, dnstest.DropLater)

	got := execute(t, binary, "", importCmd, zoneName, wwwName, "--server", quitting.Addr.String(), "--timeout", "500ms")
	if got.code != 3 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stderr", got.stderr, "not written, no usable reply:")
	expect(t, "stderr", got.stderr, "www A")
}

func TestRulesAndNamesFilesHaveALimit(t *testing.T) {
	t.Parallel()

	binary := build(t)
	large := write(t, "large.txt", strings.Repeat("a", 1<<20+1))

	got := execute(t, binary, "", check, zoneFile(t, header+body), "--ignore-file", large, "--server", "127.0.0.1:9")
	if got.code != 3 || !strings.Contains(got.stderr, "too large") {
		t.Errorf("rules: %+v", got)
	}

	got = execute(t, binary, "", importCmd, zoneName, "--names-file", large, "--server", "127.0.0.1:9")
	if got.code != 3 || !strings.Contains(got.stderr, "too large") {
		t.Errorf("names: %+v", got)
	}
}

func TestImportAsksEveryTypeAndSaysSo(t *testing.T) {
	t.Parallel()

	binary := build(t)
	live := header + body + `
sub NS ns.sub.example.test.
sub DS 12345 13 2 49FD46E6C4B45C55D4AC3E3C9A5D3C7F4E3BD1B8D34B3B7A3E3F4A5B6C7D8E9F
ns.sub A 192.0.2.99
www SSHFP 1 1 123456789ABCDEF67890123456789ABCDEF67890
www NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:x@example.test!" .
www URI 1 1 "https://example.test/"
www LOC 52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m
`
	got := execute(t, binary, "", append([]string{importCmd, zoneName, wwwName, "sub", "ns.sub"}, servers(t, live)...)...)
	if got.code != 0 {
		t.Fatalf("outcome = %+v", got)
	}

	for _, want := range []string{"sub.example.test.\t300\tIN\tNS\tns.sub.example.test.", "sub.example.test.\t300\tIN\tDS", "ns.sub.example.test.\t300\tIN\tA\t192.0.2.99", "SSHFP", "NAPTR", "URI", "LOC"} {
		expect(t, "zone file", got.stdout, want)
	}

	expect(t, "stderr", got.stderr, "asked: A, AAAA, CNAME, MX, TXT, SRV, CAA, SSHFP, NAPTR, HTTPS, SVCB, TLSA, DNAME, PTR, LOC, URI at every name, NS at the top of the zone, NS and DS and the glue at a delegation")

	if strings.Contains(got.stderr, "no usable reply") {
		t.Errorf("a delegation gave no usable reply:\n%s", got.stderr)
	}
}

func TestImportWithOneServerThatStopsAnsweringWritesNothingAboutIt(t *testing.T) {
	t.Parallel()

	binary := build(t)
	good := dnstest.Start(t, "example.test.", header+body, dnstest.Normal)
	quitting := dnstest.Start(t, "example.test.", header+body, dnstest.DropLater)

	got := execute(t, binary, "", importCmd, zoneName, wwwName, "--server", good.Addr.String(), "--server", quitting.Addr.String(), "--timeout", "500ms")
	if got.code != 3 || strings.Contains(got.stdout, "www.example.test.\t") {
		t.Errorf("outcome = %+v", got)
	}
}

func TestTheWholeRunHasATimeLimit(t *testing.T) {
	t.Parallel()

	binary := build(t)
	slow := dnstest.Start(t, "example.test.", header+body, dnstest.Normal)

	got := execute(t, binary, "", check, zoneFile(t, header+body), "--server", slow.Addr.String(), "--rate", "2", "--max-time", "1s")

	if got.code != 3 || strings.Contains(got.stdout, "as they should be") {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stderr", got.stderr, "the time for the whole run (--max-time) was used up")

	expect(t, "stderr", got.stderr, "--max-time")
}

func TestSaysWhatItWillAskBeforeALargeRun(t *testing.T) {
	t.Parallel()

	binary := build(t)
	server := dnstest.Start(t, "example.test.", header+body, dnstest.Normal)
	got := execute(t, binary, "", check, zoneFile(t, header+body), "--server", server.Addr.String(), "--rate", "2", "--max-time", "1s")

	expect(t, "stderr", got.stderr, "questions for each of 1 servers, about")
	expect(t, "stderr", got.stderr, "more than --max-time")
}

func TestNotAskedIsInTheOutput(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, "", append([]string{check, zoneFile(t, header+body), "--json"}, servers(t, header+body)...)...)

	for _, want := range []string{`"not_asked"`, "names that are not in the file", `"parent_seen": false`, `"questions_per_server"`} {
		expect(t, "stdout", got.stdout, want)
	}
}

func TestAnErrorWithSeveralLinesKeepsThem(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, "", check, zoneFile(t, header+body), "--root", "127.0.0.1:1", "--timeout", "1s")

	if strings.Contains(got.stderr, `\u{a}`) {
		t.Errorf("a line break was written as text:\n%s", got.stderr)
	}
}

func TestAZoneFileNamesItsZoneBySOA(t *testing.T) {
	t.Parallel()

	binary := build(t)
	path := filepath.Join(t.TempDir(), "db.other")
	text := "$TTL 1h\nexample.test. IN SOA ns1 host 1 3600 600 86400 300\nns1.example.test. A 127.0.0.1\nexample.test. NS ns1.example.test.\n"

	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	got := execute(t, binary, "", append([]string{check, path, ignoreFlag, "ns1"}, servers(t, header+body)...)...)
	expect(t, "stdout", got.stdout, "example.test: asked")
}

// findings returns the output without the line that names what was not asked.
func findings(output string) string {
	var kept []string

	for line := range strings.SplitSeq(output, "\n") {
		if !strings.HasPrefix(line, "Not asked:") {
			kept = append(kept, line)
		}
	}

	return strings.Join(kept, "\n")
}

func TestImportNamesANameServerInsideADelegationThatHasNoAddress(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, "", append([]string{importCmd, zoneName, "in"}, servers(t, header+body+"in NS ns.in\n")...)...)

	if got.code != 1 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stderr", got.stderr, "no address is known for a name server of a delegation that lies in the zone, so the file cannot be loaded: ns.in.example.test")
}

func TestImportNamesAnAddressOutsideTheDelegationThatHasNone(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, "", append([]string{importCmd, zoneName, "dev"}, servers(t, header+body+"dev NS dns9\n")...)...)

	if got.code != 1 {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stderr", got.stderr, "so the file cannot be loaded: dns9.example.test")
}

func TestImportLeavesOutAnAddressThatTheServersDisagreeOn(t *testing.T) {
	t.Parallel()

	binary := build(t)
	got := execute(t, binary, "", append([]string{importCmd, zoneName, "dev"}, servers(t, header+body+"dev NS dns9\n"+"dns9 A 192.0.2.99\n", header+body+"dev NS dns9\n"+"dns9 A 192.0.2.98\n")...)...)

	if got.code != 1 || strings.Contains(got.stdout, "dns9.example.test.\t300\tIN\tA") {
		t.Fatalf("outcome = %+v", got)
	}

	expect(t, "stderr", got.stderr, "answer differently: glue of dev NS")
}
