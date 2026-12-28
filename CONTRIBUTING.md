# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- [Go](https://go.dev/dl/); the toolchain is pinned in `.go-version` and `make` fetches it
- make and `jq`
- A C compiler, which the race detector needs on Linux and Windows
- `make setup` installs the remaining tools into `.tools`

## The lab

`make check` needs nothing but the tools above. The tests of the name server logic run against servers written in Go (`internal/dnstest`) on the loopback address. Those cannot say what a real server does, so `lab/run` runs the program in a container against NSD, Knot, Unbound, `named-checkzone` and `dig`, with a root, a parent zone and three zones:

```sh
lab/run
lab/run bench
```

It needs Docker, builds an image once (`zonewant-lab-servers`) and removes its container afterwards. `bench` measures a check of 500 names. Run it on a quiet machine, and name the load next to a number.

The start time budget is measured with a build for release:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/zonewant ./cmd/zonewant
python3 -c "import subprocess,time;t=sorted((lambda s:(subprocess.run(['/tmp/zonewant','--version'],capture_output=True),time.perf_counter()-s)[1])(time.perf_counter()) for _ in range(200));print(t[int(len(t)*.99)-1]*1000,'ms')"
```

## Deviations

- The tests of the program build it with the tag `covertest` (`cmd/zonewant/covertest.go`). Go counts the coverage of a built program only when it holds the same packages as the test binary, and the test binary holds the test server package.
- The lab is not part of the checks of CI: it needs Docker and takes minutes.
