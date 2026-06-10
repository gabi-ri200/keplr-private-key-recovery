# Changelog

## v1.0.0

- Keystore parsing for the standard JSON envelope layout.
- scrypt and PBKDF2 key derivation with AES-128-CTR decryption.
- Integrity MAC verification before any payload is returned.
- Ordered candidate recovery from repeated flags and wordlist files.
- Subcommands: `inspect`, `decrypt`, `recover`.
