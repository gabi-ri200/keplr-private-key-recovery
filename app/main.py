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
