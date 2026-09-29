"""Command line interface for the Keplr Private Key Extractor."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from .recovery import (
    RecoveryError,
    RecoveryResult,
    decrypt_keystore,
    parse_keystore,
    recover_with_candidates,
)


def _load_candidates(args: argparse.Namespace) -> List[str]:
    candidates: List[str] = list(getattr(args, "password", None) or [])
    wordlist = getattr(args, "wordlist", None)
    if wordlist:
        try:
            with open(wordlist, "r", encoding="utf-8") as handle:
                candidates.extend(line.rstrip("\r\n") for line in handle)
        except OSError as exc:
            raise RecoveryError(f"cannot read wordlist: {exc.strerror}") from exc
    seen = set()
    unique: List[str] = []
    for item in candidates:
        if item and item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def _emit(result: RecoveryResult, as_json: bool, show_password: bool) -> None:
    if as_json:
        payload = {
            "attempts": result.attempts,
            "export_hex": result.export_hex(),
            "keystore_address": result.keystore.address,
            "matched": True,
        }
        if show_password:
            payload["candidate"] = result.password
        print(json.dumps(payload, sort_keys=True))
        return
    print(f"attempts={result.attempts}")
    if show_password:
        print(f"candidate={result.password}")
    print(f"export_hex={result.export_hex()}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keplr-private-key",
        description="Offline keystore and vault decryption with raw key export.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect = subparsers.add_parser("inspect", help="summarize a keystore envelope")
    inspect.add_argument("keystore", help="keystore JSON file or inline JSON")

    decrypt = subparsers.add_parser("decrypt", help="decrypt with a known passphrase")
    decrypt.add_argument("keystore", help="keystore JSON file or inline JSON")
    decrypt.add_argument("--password", required=True, help="passphrase to verify")
    decrypt.add_argument("--json", action="store_true", help="emit JSON output")

    recover = subparsers.add_parser("recover", help="try candidate passphrases in order")
    recover.add_argument("keystore", help="keystore JSON file or inline JSON")
    recover.add_argument("--password", action="append", default=[], help="candidate passphrase (repeatable)")
    recover.add_argument("--wordlist", help="file with one candidate passphrase per line")
    recover.add_argument("--json", action="store_true", help="emit JSON output")
    recover.add_argument("--show-password", action="store_true", help="include the matched candidate")
    return parser


def run(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        keystore = parse_keystore(args.keystore)
        if args.command == "inspect":
            summary = {
                "address": keystore.address,
                "cipher": keystore.cipher,
                "ciphertext_bytes": len(keystore.ciphertext),
                "kdf": keystore.kdfparams.kdf,
                "version": keystore.version,
            }
            print(json.dumps(summary, sort_keys=True))
            return 0
        if args.command == "decrypt":
            plaintext = decrypt_keystore(keystore, args.password)
            result = RecoveryResult(
                plaintext=plaintext,
                password=args.password,
                attempts=1,
                keystore=keystore,
            )
            _emit(result, args.json, show_password=False)
            return 0
        candidates = _load_candidates(args)
        if not candidates:
            raise RecoveryError("no candidate passphrases supplied")
        result = recover_with_candidates(keystore, candidates)
        _emit(result, args.json, show_password=args.show_password)
        return 0
    except RecoveryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def main() -> int:
    return run()


if __name__ == "__main__":
    raise SystemExit(main())
