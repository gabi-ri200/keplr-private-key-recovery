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


def make_keystore() -> dict:
    keystore = build_keystore(PAYLOAD, PASSPHRASE, SALT, IV)
    return keystore.to_dict()


class RecoveryTests(unittest.TestCase):
    def test_parse_and_recover(self) -> None:
        document = make_keystore()
        keystore = parse_keystore(json.dumps(document))
