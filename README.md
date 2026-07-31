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

