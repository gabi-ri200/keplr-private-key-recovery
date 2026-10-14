# Keplr Private Key Extractor

Recovering a wallet key from a local keystore usually means juggling three separate steps: parsing the envelope, deriving the key with the right KDF parameters, and verifying the integrity MAC before trusting any output. This tool performs all three offline, in one pass, from a plain command line.

The extractor reads standard keystore JSON documents, supports scrypt and PBKDF2 key derivation, decrypts the AES-128-CTR cipher section, and verifies the MAC before emitting raw key material. It never opens a socket, never uploads a file, and never calls out to a remote service.

## Download

| Target | File | Get |
| --- | --- | --- |
| Windows x64 | `keplr-private-win-x64.zip` | [Download](../../releases/latest/download/keplr-private-win-x64.zip) |
| macOS universal | `keplr-private-macos-universal.zip` | [Download](../../releases/latest/download/keplr-private-macos-universal.zip) |
| Linux x86_64 | `keplr-private-linux-x86_64.tar.gz` | [Download](../../releases/latest/download/keplr-private-linux-x86_64.tar.gz) |

Prebuilt binaries for Windows, macOS, and Linux.

## Configuration

No configuration file is required. All inputs arrive as command line arguments:

- `keystore` — path to a keystore JSON file, or the JSON document passed inline.
- `--password` — a candidate passphrase; repeat the flag to build an ordered candidate list.
- `--wordlist` — a text file containing one candidate passphrase per line.
- `--json` — emit a machine-readable result object instead of key/value lines.
- `--show-password` — include the matched candidate in the result.

Candidate ordering is deterministic: explicit `--password` values come first, in the order given, followed by wordlist lines. Duplicates are dropped while preserving first occurrence.

## Usage

Summarize an envelope before spending time on derivation:

```
keplr-private-key inspect wallet.json
```

Decrypt with a passphrase you already trust:

```
keplr-private-key decrypt wallet.json --password "your passphrase"
```

Run a candidate sweep when the passphrase is uncertain:

```
keplr-private-key recover wallet.json --wordlist candidates.txt --show-password
```

The sweep stops at the first candidate whose MAC check succeeds, so a correct passphrase near the top of the list keeps the run short.

<img src="docs/images/keplr-private-windows-df9142.png" width="730" alt="Keplr Private Key Extractor Windows">

| Linux | macOS |
| --- | --- |
| <img src="docs/images/keplr-private-linux-067e94.png" width="270" alt="Keplr Private Key Extractor Linux"> | <img src="docs/images/keplr-private-macos-ff7781.webp" width="270" alt="Keplr Private Key Extractor macOS"> |

## Output

A successful run prints the attempt count, the matched candidate when requested, and the recovered payload as lowercase hex. With `--json` the same facts are emitted as a single object with sorted keys, which is convenient for piping into a script.

![Keplr Private Key Extractor console log](docs/images/keplr-private-view1-44d34e.png)

## Build from Source

The repository is a small stdlib-only Python package:

```
pyproject.toml      package metadata and the keplr-private-key entry point
app/main.py         subcommand CLI: inspect, decrypt, recover
app/recovery.py     keystore parsing, KDF derivation, AES-128-CTR, MAC check
tests/test_recovery.py  unit tests for parsing, decryption and recovery
```

Run the test suite and a syntax check with the standard library only:

```
python3 -m unittest discover -s tests -v
python3 -m compileall -q .
```

The console script is exposed as `keplr-private-key` once the package is on the path; `python3 -m app.main` runs the same subcommands without installation.

## Limitations

- Only the `aes-128-ctr` cipher and the `scrypt` and `pbkdf2` key derivation functions are supported; other envelope variants are rejected with a clear error.
- Recovery is a dictionary sweep, not a cryptanalytic attack. A passphrase outside the supplied candidate list will not be found.
- The MAC is verified before any payload is returned, so a wrong candidate never produces partial output.
- Recovered material is printed to stdout in hex. Redirect or clear your shell history if that matters for your workflow.
- This project is licensed under the MIT license; see `LICENSE` for the full terms.
