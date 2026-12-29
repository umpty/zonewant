<img src=".github/logo.svg" width="72" height="72" alt="">

# zonewant

Compares what every name server of a domain answers with a file of how it should be.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- zonewant
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name zonewant
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/zonewant` and `brew upgrade`.

## Usage

Give it a zone file. It needs no account at your provider and no key, and it changes nothing:

```sh
zonewant check example.test.zone
```

It finds the name servers of the zone from the root down, asks each address of each of them directly, and compares:

```
example.test: found 3 name servers: ns1.example.test, ns2.example.test, ns3.example.test
@    MX   have 10 old.mail.example.net.   want 10 mail.example.test. on ns3.example.test (1 of 3 servers)
@    TXT  extra "google-site-verification=..." #e979d42b (not in file) on ns3.example.test (1 of 3 servers)
www  A    missing 192.0.2.11 on ns3.example.test (1 of 3 servers)
note: the serial of the zone differs: ns1.example.test 2026122801, ns2.example.test 2026122801, ns3.example.test 2026122701
25 of 27 records as they should be, 2 differ. 3 name servers answered.
Not compared: the TTL of every record.
Not asked: names that are not in the file; at a name of the file, any type but A, AAAA, CNAME, MX, TXT, SRV, CAA, SSHFP, NAPTR, HTTPS, SVCB, TLSA, DNAME, PTR, LOC, URI and what the file holds; at a delegation, any type but NS and DS.
Records that are not in the file can only be found by name.
```

The zone is the owner of the SOA record in the file, or else its `$ORIGIN`, or else the file name without `.zone`. `--origin` says it, and `-` reads the file from standard input.

### Exit codes

| Code | Means |
|---|---|
| 0 | Every name server answered every question, and everything is as the file says |
| 1 | Something differs, or a name server does not serve the zone |
| 2 | Wrong usage |
| 3 | Something could not be checked: a name server was silent, refused, failed (also for one type at one name) or is a cache, or the network answers in the place of the name servers, or the file could not be read |

"Equal" does not cover the kinds of record that the output lists as not asked: the `Not asked:` line names them.

Exit code 1 wins over 3: when something differs and a server was not reached, both are in the output. The words "as they should be" are only used for records that every name server of the zone was asked and answered.

### When it gives no verdict

```
$ zonewant check example.test.zone --server 127.0.0.4 --server 127.0.0.5 --server 127.0.0.1 --timeout 500ms
not checked: 127.0.0.1:53: cannot be reached: read: connection refused
0 of 24 records as they should be, 24 not checked. 2 name servers answered.
```

A name server that does not answer, answers `SERVFAIL`, or answers as a cache makes the whole answer "not checked" (exit code 3), also with `--quiet`. A cut reply that TCP cannot complete is not used either. A cache is a reply without the authority bit, or with recursion available: it may be old. When all of the servers asked are like that, or when a question to an address that has no name server (192.0.2.53, reserved for documentation) is answered, the network is answering in the place of the name servers, and the output is only:

```
No verdict: this network answers DNS questions in the place of name servers: a question to 192.0.2.53, which has no name server, was answered.
```

Run it from a network that lets port 53 through, or from a server. The question to 192.0.2.53 is skipped when every server asked is on the loopback address.

### What is compared

The tool keeps one list of what it asks, and "as they should be" is only said about that list. The output has a `Not asked:` line (and `not_asked` in JSON) that names the rest: the types that were not asked, and the questions that the rules left out.

| | |
|---|---|
| Servers | Every address of every name server: the ones the parent zone gives as glue and the ones the zone itself gives for the same name servers, together. A name server that has other addresses at the parent than in the zone is a finding. The names come from the parent zone and from the zone |
| Names | The names in the file, and nothing below them. A record under a name that is not in the file is not found |
| Types | At every name of the file: A, AAAA, CNAME, MX, TXT, SRV, CAA, SSHFP, NAPTR, HTTPS, SVCB, TLSA, DNAME, PTR, LOC and URI, and what the file holds. NS at the top of the zone. NS and DS at every delegation, and nothing else there. Other types are not asked |
| Not a difference | Order, case and spelling of names (`\032` or a space, `\119` or `w`), how an IPv6 address is written, how a TXT value is split into strings, the order of SVCB parameters, TTL |
| Left out | SOA, DNSSEC records (RRSIG, NSEC, NSEC3, NSEC3PARAM, DNSKEY, CDS, CDNSKEY and a DS at the top), records below a delegation (glue), and what the rules leave out. The output counts them |
| The parent | When the servers of the zone also hold the parent zone, what the parent says cannot be seen. The output says so, and `parent_seen` is false. It is never guessed |

A failed answer is only left out of the result when all three hold: the type is an unusual one (SRV, SSHFP, NAPTR, HTTPS, SVCB, TLSA, DNAME, PTR, LOC, URI) that the file does not hold, the server gave no usable answer for that type at any name, and no other server has a record of that type at a name where this one failed. The server is then named in a note, `not answered by this server`. Every other failure, such as one SERVFAIL for AAAA or DS, or one failure for SRV while other names answered, is "not checked" (exit code 3). A server that gives no answer for an unusual type at the first three names is not asked that type any more, and the note says so: a silent type costs at most about 10 s with the defaults, however many names there are. A server that refuses an unusual type slowly is given up on the same way once the replies for that type have taken 20 s in total without one answer, and the announcement says so.

A file that lists no NS record at the top still gets the name servers asked: the NS records that the servers have are extra, unless a rule leaves them out (`--ignore '@ NS'`).

Before a large run it says how many questions are coming and how long that takes, from the pace and from the time that the first replies took, so that it is right for a far server too: `--rate` changes the pace, and `--max-time` (30 minutes) stops the whole run, with nothing compared.

### Rules

```sh
zonewant check example.test.zone --ignore _acme-challenge --ignore 'www TXT' --ignore 'any @ A'
zonewant check example.test.zone --ignore-file rules.txt
```

One rule per line:

| Rule | Means |
|---|---|
| `NAME` | Leave out this name and everything below it. `*` matches one label |
| `NAME TYPE` | Leave out this type at this name only |
| `any NAME TYPE` | The type must exist at the name, with any value. It is a wanted record of its own, also when the file holds nothing of that type there. With a star in the name it loosens every name of the file that it matches and asks nothing of its own. For ALIAS, ANAME and proxied records, where the servers give addresses that change. A line with ALIAS or ANAME in the file itself is not a zone file line: remove it and use the rule |

`@` is the top of the zone. A name without a final dot is relative to it. Text after `;` or `#` is ignored in a file. A rule for the whole zone is refused.

### Importing a file

```sh
zonewant import example.test www mail _dmarc > example.test.zone
```

writes a zone file from what the name servers answer for the names (and the top of the zone, and the name servers in the zone), and `zonewant check` on it finds no difference. It asks every type that `check` asks, and says so on stderr. At a delegation it asks NS and DS and writes every address of its name servers that lie in the zone (the glue that the parent gives, or the answer for the name), or, when the server also holds the delegated zone, the addresses from its answer or from the child zone, and leaves the names below it alone. A name server of a delegation that lies in the zone and has no known address is named on stderr, with exit code 1: the file could not be loaded without it. A record that the servers disagree on is left out and named on stderr, with exit code 1. That holds for every record that `import` writes, the addresses of name servers in the zone included: a server that has no address for a name does not count, a server that gives no usable reply does. `import` writes TXT values in full, so keep the file private. `--names-file` reads the names from a file.

### Options

`zonewant help check` and `zonewant help import` list every option. In short:

| Option | |
|---|---|
| `--server ADDRESS` | Ask this server and look up nothing. Can be repeated. The output says that the name servers of the zone were not looked up |
| `--root ADDRESS` | Start looking up from this server instead of the root servers |
| `--max-time DURATION` | Time for the whole run, 30m unless told otherwise, 0 for no limit |
| `--rate N` | Questions a second for one name server. 100 unless told otherwise, 0 for no limit |
| `--timeout DURATION` | Time to wait for one reply, 2s unless told otherwise |
| `--only-ipv4`, `--only-ipv6` | Use one family of addresses. A name server with no address of that family is not asked, and is named |
| `--show-txt` | Show TXT values in full. Otherwise they are cut after their first characters, with a short id, because they hold tokens. SPF and DMARC records are public policy and are always shown whole |
| `--json` | Write JSON, see [docs/json.md](docs/json.md) |
| `--quiet` | Leave out the lines that say what was asked. What was not checked and the last line stay |

On a terminal, `check` shows how many questions are answered, once a second, on stderr. `zonewant completions bash|zsh|fish` prints a completion script and `zonewant man` the manual page.

### Pace

A name server that rate limits identical answers cuts or drops the answers to a fast run of "no data" questions, so one server gets 100 questions a second. Every name of the file costs 16 questions, and the output says before a large run how many questions are coming. On a lab of two NSD servers with 500 names (8,000 questions to each):

| | Time | Memory |
|---|---|---|
| default, 100 a second per server | 81 s | 19 MB |
| `--rate 0` | 44 s, with the default rate limiting of NSD 4.12 | 20 MB |

Median of two runs in a container on an Apple M4 Max, with other work on the machine. Reading a file of 10,000 records takes 80 ms.

## What it cannot see

- Records under names that are not in the file. That needs a zone transfer. `import` with a list of names is the way.
- Differences by region or by the address of the asker: two runs from two places can differ without a change.
- A name server that is both authoritative and a resolver answers with recursion available, and is treated as a cache. Turn recursion off on it.
- A name server with an address that cannot be reached from here, for example an IPv6 one on a network without IPv6, makes the answer "not checked". `--only-ipv4` leaves those addresses out, and says so.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md). `lab/run` tests against NSD, Knot, Unbound, BIND's `named-checkzone` and `dig` in a container.

## License

[MIT](LICENSE)
