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
        self.assertEqual(keystore.kdfparams.kdf, "pbkdf2")
        self.assertEqual(keystore.cipher, "aes-128-ctr")
        self.assertEqual(len(keystore.ciphertext), len(PAYLOAD))
        result = recover_with_candidates(keystore, ["first-guess", "second-guess", PASSPHRASE])
        self.assertEqual(result.plaintext, PAYLOAD)
        self.assertEqual(result.password, PASSPHRASE)
        self.assertEqual(result.attempts, 3)
        self.assertEqual(result.export_hex(), PAYLOAD.hex())

    def test_candidate_order_and_failure(self) -> None:
        keystore = parse_keystore(json.dumps(make_keystore()))
        with self.assertRaises(RecoveryError):
            decrypt_keystore(keystore, "wrong-pass")
        with self.assertRaises(RecoveryError):
            recover_with_candidates(keystore, ["alpha", "beta"])
        result = recover_with_candidates(keystore, ["alpha", PASSPHRASE, "omega"])
        self.assertEqual(result.attempts, 2)
        self.assertEqual(result.plaintext, PAYLOAD)
        self.assertEqual(result.export_hex(), b"payload".hex() if PAYLOAD == b"payload" else PAYLOAD.hex())

    def test_cli_recover_json(self) -> None:
        document = make_keystore()
        code = run([
            "recover",
            json.dumps(document),
            "--password",
            "alpha",
            "--password",
            PASSPHRASE,
            "--json",
        ])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
