import json
import unittest

from app.main import run
from app.recovery import (
    RecoveryError,
    build_keystore,
    decrypt_keystore,
    parse_keystore,
    recover_with_candidates,
)

SALT = bytes(range(16))
IV = bytes(range(16, 32))
PASSPHRASE = "vault-pass"
PAYLOAD = b"raw-key-material"


