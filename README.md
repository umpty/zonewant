<img src=".github/logo.svg" width="72" height="72" alt="">

# zonewant

Compares what every name server of a domain answers with a file of how it should be.

Not released yet.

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

```sh
zonewant
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
