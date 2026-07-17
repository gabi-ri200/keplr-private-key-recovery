"""Offline keystore and vault decryption helpers.

The module implements the standard keystore envelope layout used by browser
wallets: a key derivation function (scrypt or pbkdf2), an AES-128-CTR cipher
section and an integrity MAC. Everything here is stdlib only and performs no
network access.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence

BLOCK_BITS = 128
BLOCK_BYTES = BLOCK_BITS // 8


class RecoveryError(ValueError):
    """Raised when a keystore cannot be parsed or decrypted."""


@dataclass(frozen=True)
