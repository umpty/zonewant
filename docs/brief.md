# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md) |
| Stack | go |
| Owner | ssl |

## Problem

A zone is moved to another provider, a record is changed by hand in a web panel, a secondary name server stops transferring. Afterwards somebody has to know whether every name server of the domain says what the zone file says it should. The tools that compare a file with DNS (DNSControl, octoDNS) ask the account at the provider, so they need a key that can change DNS, and they believe what the provider says about its own servers. What matters is what each server answers to a question from outside, and a server that still gives the old answer is the one that bites.

## Users

People who run DNS for a domain, or who move it: administrators, developers, people at a small agency. They keep or can make a zone file, and they know what an NS record is. A check runs in a pipeline or from cron, so it needs no account, no key and no state.

## Prior art

Run on the same lab: three name servers on loopback (two NSD, one Knot) for a zone of 27 records, one of them with an old MX, a missing address and an extra TXT record, and a Unbound in front of one of them.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| dns_compare (joemiller) | Used. Python 2 only: it stops with a syntax error on a current Python, so it was read | Zone file against one server, nothing else needed | One server at a time. TTL counts as a difference. Last change 2022 | The idea |
| dns-migration-checker (shahvez-fazail) | Used, 2026-12-28 | Normalizes case, split TXT and IPv6. Marks mail records. Reads a zone file | One old and one new server, not every server of the zone. Compares a list of names that is given (`www`, `mail`, `autodiscover` by default) and asks one server at a time. Prints a TXT value in full, a verification token with it | Normalizing before comparing |
| DNSControl 5.13 | Read, its manual | `preview` shows every difference. 85 providers | Needs a key that can change DNS. Trusts the provider, not the servers | The preview layout |
| octoDNS 1.22 | Read, its manual | The same, with YAML and many sources | The same. A record in the zone that is not in the config cannot be accepted (#1470) | Nothing |
| Zonemaster 8.0 | Read, its manual | The health of a zone, very thorough | Does not know what was wanted | The list of delegation faults |
| dig | Used | The truth about one question to one server | One question, one server, no file | The reference to check against, in the lab |

## What makes this one worth using

It compares through DNS itself, asks every name server of the zone directly, and does not give a verdict where it did not look:

1. It needs no account and no key. It finds the name servers from the root down, from the parent zone and from the zone itself, and asks each address of each of them, over UDP and then TCP, with recursion off. It requires the authority bit, so that a cache is not taken for the zone.
2. "The same" is only said when every name server answered every question. A server that is silent, refuses, fails or answers as a resolver gives exit code 3, and the output names it. This Mac is on a network that answers DNS questions in the place of others: the tool asks one question of an address that has no name server, and when that is answered it gives no verdict at all.
3. A record that is not in the file shows up when it is under a name of the file, and the output always says that records under other names can only be found by name. No claim of "no extra records" is ever made.
4. It finds the server that lags: the output names the servers a difference is on, and says "1 of 3 servers".

## Stack

Go: a network tool that ships as one static binary, and `github.com/miekg/dns` is the mature DNS library of the language: it reads zone files (`$ORIGIN`, `$TTL`, brackets, relative names, generic records), speaks UDP and TCP with EDNS and was used for the servers of the tests ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md), step 3). Rust was ruled out: there is no zone file reader of that quality there, and the speed is limited by questions per second and not by the program.

## Scope

- `zonewant check ZONEFILE` compares what every name server answers with the file, as text for people or as JSON.
- `zonewant import DOMAIN [NAME...]` writes a zone file from what the name servers answer for a list of names.
- An ignore list: names that others manage, a type at one name, and "some record of this type exists" for names that a provider keeps up to date (ALIAS, ANAME, proxied records).
- `--server` to ask named servers, and `--root` to start the search from other servers.

## Non goals

- Changing DNS, provider accounts and keys, monitoring and messages.
- Public resolvers: only authoritative servers are asked.
- Finding records under names that are not in the file, which needs a zone transfer. A name list for `import` is the way.
- TTL, SOA and DNSSEC records. They are left out and the output says so.
- DNS over TLS or HTTPS, and views that answer by region.
- A daemon, a cache between runs, a configuration file.
- Differences between names inside a delegated child zone (glue under a delegation is left out and counted).

## Updates

One command installs and updates it on Linux, macOS and Windows, with the umpty installer or Homebrew. Nothing is stored between runs, so there is nothing to migrate.

## Budgets

On the reference machine, an Apple M4 Max, measured while other work ran on it (load 35 to 100), so times that depend on the load are named as such. The questions are measured on the lab in a container. `go test -bench` and `lab/run bench` measure them.

| Budget | Target | Measured by |
|---|---|---|
| Start: processor time (user and system) of `--version`, 99th percentile of 200 runs | under 50 ms. Measured 13.4 ms, median 10.6 ms. The wall time depends on the load of the machine, which was 35 | the loop in CONTRIBUTING.md |
| Reading a zone file of 10,000 records | under 500 ms | `BenchmarkParse10000Records` |
| Resident memory of a check of 500 names against 2 servers | under 50 MB. Measured 21 MB | `lab/run bench` |
| Questions at one name server | at most 100 a second, unless `--rate` says otherwise | the pacer test |

## Entry points

| Input | Defended against |
|---|---|
| Arguments | Parsed into types before anything is read. A server must be an IP address. A timeout and a rate have limits |
| The zone file | Read up to 16 MiB and 100,000 records. `$INCLUDE` is refused, because it reads other files. A record outside the zone, another class and a bad name are errors with the line. `$GENERATE` is bounded by the record limit |
| The rules file and the names file | Up to 1 MiB, 10,000 lines. A rule for the whole zone is refused |
| Replies of name servers | Every reply must answer the question that was asked. A reply that is cut is asked again over TCP. A reply without the authority bit, or with recursion available, is not used. A name server may name at most 32 addresses. A server that stops answering after three failures in a row is not asked more |
| Names and values in output | Everything printed passes through one function that writes out control characters, bidirectional marks, invisible characters and bytes that are not UTF-8 |
| TXT values | Shortened to their first characters with a short id, in text and in JSON, unless `--show-txt` is given. `import` writes whole values, because a file with cut values is wrong |
| The network | The tool sends questions only. It asks 100 questions a second of one server at most, and the addresses 192.0.2.53 (documentation range, once, to see whether something answers in the place of name servers) |

## Choices

- **Exit codes.** 0 equal, 1 different, 2 wrong usage, 3 could not check: the handbook asks for 3, and 2 stays for usage errors.
- **Authority bit and recursion.** A reply counts only when AA is set and RA is not. A resolver that copies the bit of its upstream (Unbound with a stub zone does) is caught by RA. The price is that a server that is both authoritative and a resolver gives exit code 3 until its recursion is off.
- **Names of the file only.** For every name in the file the tool asks the types of the file and A, AAAA, CNAME, MX, TXT, SRV, CAA, SSHFP, NAPTR, HTTPS, SVCB, TLSA, DNAME, PTR, LOC and URI, NS at the top, and NS and DS at a delegation, so a record of another type at the same name shows as extra. What it does not ask is named in the output.
- **Types that a provider refuses.** A failure is left out only for an unusual type that the file does not hold, that the server never answered at any name, and that no other server has a record of at the failing names. Everything else is "not checked". A type with no answer at the first three names is not asked of that server any more, or after 20 s of waiting in total for a type that it only refuses, which bounds the time.
- **One list of servers.** Every address of every name server, from the glue of the parent and from the zone itself. A difference between them is a finding.
- **TXT values are joined** before they are compared. Strings of one TXT record are separate in DNS, but every use of them (SPF, DKIM, verification) reads their concatenation.
- **The pace.** 100 questions a second per server, because a name server that rate limits identical answers (NSD does by default) answers a fast burst of "no data" replies with cut or lost answers.
- **A wildcard.** When the answer for a name is the answer of the wildcard of its parent, the finding says so: the name itself may be missing.

## Deviations

- **The test servers are written in Go**, as the handbook asks for the DNS library, and also run in containers with NSD, Knot and Unbound (`lab/run`), because a fake server cannot say what a real one does. The lab needs Docker and is not part of `make check`.
- **The tests build the program with the tag `covertest`**, which links the test server package into it, so that the coverage of the program is counted (`cmd/zonewant/covertest.go`).

## Done

- Each of the five worst faults of the idea has a test, and the test fails when its check is taken away: a server that drops packets, a name that is not in the file, spelling and order, a server without the authority bit, a marker value in a TXT record.
- The lab passes against NSD, Knot, Unbound, `named-checkzone` and `dig`.
- Every option, exit code and JSON field is documented and has a test.
- A check against a zone with a lagging server names that server and exits 1, and against a silent server exits 3.
- The README was followed literally in a clean container.
