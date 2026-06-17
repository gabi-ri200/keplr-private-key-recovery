# Quickstart

1. Locate the keystore JSON file exported from the wallet.
2. Run `keplr-private-key inspect wallet.json` to confirm the KDF and cipher.
3. Run `keplr-private-key decrypt wallet.json --password "your passphrase"`.
4. If the passphrase is uncertain, collect candidates in a text file and run
   `keplr-private-key recover wallet.json --wordlist candidates.txt`.

All steps run offline; no network access is performed at any point.
