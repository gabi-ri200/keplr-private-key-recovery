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
class KdfParams:
    """Parameters for the key derivation function of a keystore."""

    kdf: str
    salt: bytes
    dklen: int = 32
    n: int = 0
    r: int = 0
    p: int = 0
    c: int = 0

    @classmethod
    def from_dict(cls, data: dict) -> "KdfParams":
        if not isinstance(data, dict):
            raise RecoveryError("kdfparams must be an object")
        name = str(data.get("kdf", "")).lower()
        if name not in ("scrypt", "pbkdf2"):
            raise RecoveryError(f"unsupported kdf: {name or 'missing'}")
        salt = _decode_hex(data.get("salt"), "kdfparams.salt")
        dklen = _positive_int(data.get("dklen", 32), "kdfparams.dklen")
        return cls(
            kdf=name,
            salt=salt,
            dklen=dklen,
            n=_non_negative_int(data.get("n", 0), "kdfparams.n"),
            r=_non_negative_int(data.get("r", 0), "kdfparams.r"),
            p=_non_negative_int(data.get("p", 0), "kdfparams.p"),
            c=_non_negative_int(data.get("c", 0), "kdfparams.c"),
        )

    def to_dict(self) -> dict:
        out = {"kdf": self.kdf, "salt": self.salt.hex(), "dklen": self.dklen}
        if self.kdf == "scrypt":
            out.update({"n": self.n, "r": self.r, "p": self.p})
        else:
            out.update({"c": self.c})
        return out


@dataclass(frozen=True)
class CipherParams:
    """Parameters for the AES-CTR cipher section of a keystore."""

    iv: bytes

    @classmethod
    def from_dict(cls, data: dict) -> "CipherParams":
        if not isinstance(data, dict):
            raise RecoveryError("cipherparams must be an object")
        iv = _decode_hex(data.get("iv"), "cipherparams.iv")
        if len(iv) != BLOCK_BYTES:
            raise RecoveryError(f"iv must be {BLOCK_BYTES} bytes")
        return cls(iv=iv)

    def to_dict(self) -> dict:
        return {"iv": self.iv.hex()}


@dataclass(frozen=True)
class Keystore:
    """Parsed keystore envelope."""

    version: int
    ciphertext: bytes
    mac: bytes
    cipher: str
    kdfparams: KdfParams
    cipherparams: CipherParams
    address: Optional[str] = None
    meta: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict) -> "Keystore":
        if not isinstance(data, dict):
            raise RecoveryError("keystore must be a JSON object")
        version = _positive_int(data.get("version", 1), "version")
        ciphertext = _decode_hex(data.get("ciphertext"), "ciphertext")
        if not ciphertext:
            raise RecoveryError("ciphertext must not be empty")
        mac = _decode_hex(data.get("mac"), "mac")
        if len(mac) != 32:
            raise RecoveryError("mac must be 32 bytes")
        cipher = str(data.get("cipher", "aes-128-ctr")).lower()
        if cipher != "aes-128-ctr":
            raise RecoveryError(f"unsupported cipher: {cipher}")
        kdfparams = KdfParams.from_dict(data.get("kdfparams", {}))
        cipherparams = CipherParams.from_dict(data.get("cipherparams", {}))
        address = data.get("address")
        meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
        return cls(
            version=version,
            ciphertext=ciphertext,
            mac=mac,
            cipher=cipher,
            kdfparams=kdfparams,
            cipherparams=cipherparams,
            address=str(address) if address is not None else None,
            meta=meta,
        )

    def to_dict(self) -> dict:
        out = {
            "version": self.version,
            "ciphertext": self.ciphertext.hex(),
            "mac": self.mac.hex(),
            "cipher": self.cipher,
            "kdfparams": self.kdfparams.to_dict(),
            "cipherparams": self.cipherparams.to_dict(),
        }
        if self.address is not None:
            out["address"] = self.address
        if self.meta:
            out["meta"] = self.meta
        return out


@dataclass(frozen=True)
class RecoveryResult:
    """Outcome of a successful decryption attempt."""

    plaintext: bytes
    password: str
    attempts: int
    keystore: Keystore

    def export_hex(self) -> str:
        return self.plaintext.hex()

    def export_text(self) -> str:
        return self.plaintext.decode("utf-8", errors="replace")


def _decode_hex(value: object, label: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise RecoveryError(f"{label} must be a hex string")
    text = value[2:] if value[:2].lower() == "0x" else value
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise RecoveryError(f"{label} is not valid hex") from exc


def _positive_int(value: object, label: str) -> int:
    number = _non_negative_int(value, label)
    if number <= 0:
        raise RecoveryError(f"{label} must be positive")
    return number


def _non_negative_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RecoveryError(f"{label} must be an integer")
    if value < 0:
        raise RecoveryError(f"{label} must not be negative")
    return value


def derive_key(password: str, params: KdfParams) -> bytes:
    """Derive the 32 byte decryption key from a password."""
    if not isinstance(password, str):
        raise RecoveryError("password must be a string")
    secret = password.encode("utf-8")
    if params.kdf == "scrypt":
        if params.n <= 1 or params.r <= 0 or params.p <= 0:
            raise RecoveryError("scrypt requires n > 1, r > 0 and p > 0")
        return hashlib.scrypt(
            secret,
            salt=params.salt,
            n=params.n,
            r=params.r,
            p=params.p,
            dklen=params.dklen,
        )
    if params.c <= 0:
        raise RecoveryError("pbkdf2 requires a positive iteration count")
    return hashlib.pbkdf2_hmac("sha256", secret, params.salt, params.c, dklen=params.dklen)


def compute_mac(derived_key: bytes, ciphertext: bytes) -> bytes:
    """Compute the integrity MAC over the ciphertext."""
    return hmac.new(derived_key, ciphertext, hashlib.sha256).digest()


def _xtime(value: int) -> int:
    shifted = (value << 1) & 0xFF
    return shifted ^ 0x1B if value & 0x80 else shifted


def _expand_key(key: bytes) -> List[List[int]]:
    if len(key) != 16:
        raise RecoveryError("aes-128-ctr requires a 16 byte key")
    words: List[List[int]] = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for index in range(4, 44):
        temp = list(words[index - 1])
        if index % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[byte] for byte in temp]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        words.append([words[index - 4][i] ^ temp[i] for i in range(4)])
    return words


def _add_round_key(state: List[int], words: Sequence[Sequence[int]], offset: int) -> None:
    for column in range(4):
        word = words[offset + column]
        for row in range(4):
            state[column * 4 + row] ^= word[row]


def _sub_bytes(state: List[int]) -> None:
    for index, byte in enumerate(state):
        state[index] = _SBOX[byte]


def _shift_rows(state: List[int]) -> None:
    for row in range(1, 4):
        values = [state[column * 4 + row] for column in range(4)]
        values = values[row:] + values[:row]
        for column in range(4):
            state[column * 4 + row] = values[column]


def _mix_columns(state: List[int]) -> None:
    for column in range(4):
        base = column * 4
        a0, a1, a2, a3 = state[base : base + 4]
        state[base] = _xtime(a0) ^ _xtime(a1) ^ a1 ^ a2 ^ a3
        state[base + 1] = a0 ^ _xtime(a1) ^ _xtime(a2) ^ a2 ^ a3
        state[base + 2] = a0 ^ a1 ^ _xtime(a2) ^ _xtime(a3) ^ a3
        state[base + 3] = _xtime(a0) ^ a0 ^ a1 ^ a2 ^ _xtime(a3)


def aes128_encrypt_block(block: bytes, key: bytes) -> bytes:
    """Encrypt a single 16 byte block with AES-128."""
    if len(block) != BLOCK_BYTES:
        raise RecoveryError("aes block must be 16 bytes")
    words = _expand_key(key)
    state = list(block)
    _add_round_key(state, words, 0)
    for round_index in range(1, 10):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, words, round_index * 4)
    _sub_bytes(state)
    _shift_rows(state)
    _add_round_key(state, words, 40)
    return bytes(state)


def _increment_counter(counter: bytearray) -> None:
    for index in range(len(counter) - 1, -1, -1):
        counter[index] = (counter[index] + 1) & 0xFF
        if counter[index]:
            return


def aes128_ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Apply AES-128-CTR; the operation is its own inverse."""
    if len(iv) != BLOCK_BYTES:
        raise RecoveryError("iv must be 16 bytes")
    counter = bytearray(iv)
    output = bytearray()
    for offset in range(0, len(data), BLOCK_BYTES):
        stream = aes128_encrypt_block(bytes(counter), key)
        chunk = data[offset : offset + BLOCK_BYTES]
        output.extend(a ^ b for a, b in zip(chunk, stream))
        _increment_counter(counter)
    return bytes(output)


def parse_keystore(raw: str) -> Keystore:
    """Parse a keystore JSON document or a path to one."""
    if not isinstance(raw, str) or not raw.strip():
        raise RecoveryError("keystore input must not be empty")
    text = raw.strip()
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RecoveryError(f"invalid keystore JSON: {exc.msg}") from exc
    else:
        try:
            with open(text, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except OSError as exc:
            raise RecoveryError(f"cannot read keystore: {exc.strerror}") from exc
        except json.JSONDecodeError as exc:
            raise RecoveryError(f"invalid keystore JSON: {exc.msg}") from exc
    return Keystore.from_dict(data)


def decrypt_keystore(keystore: Keystore, password: str) -> bytes:
    """Verify the MAC and return the decrypted payload for one password."""
    derived = derive_key(password, keystore.kdfparams)
    expected = compute_mac(derived, keystore.ciphertext)
    if not hmac.compare_digest(expected, keystore.mac):
        raise RecoveryError("integrity check failed for the supplied password")
    return aes128_ctr(keystore.ciphertext, derived[:16], keystore.cipherparams.iv)


def recover_with_candidates(
    keystore: Keystore,
    candidates: Iterable[str],
) -> RecoveryResult:
    """Try candidate passwords in order and return the first success."""
    attempts = 0
    for candidate in candidates:
        attempts += 1
        try:
            plaintext = decrypt_keystore(keystore, candidate)
        except RecoveryError:
            continue
        return RecoveryResult(
            plaintext=plaintext,
            password=candidate,
            attempts=attempts,
            keystore=keystore,
        )
    raise RecoveryError(
        f"no candidate password matched after {attempts} attempt(s)"
    )


def build_keystore(
    payload: bytes,
    password: str,
    salt: bytes,
    iv: bytes,
    kdfparams: Optional[dict] = None,
) -> Keystore:
    """Encrypt a payload into a keystore envelope (used for fixtures and re-wrapping)."""
    params = KdfParams.from_dict(
        kdfparams
        or {
            "kdf": "pbkdf2",
            "salt": salt.hex(),
            "dklen": 32,
            "c": 1024,
        }
    )
    derived = derive_key(password, params)
    ciphertext = aes128_ctr(payload, derived[:16], iv)
    return Keystore(
        version=1,
        ciphertext=ciphertext,
        mac=compute_mac(derived, ciphertext),
        cipher="aes-128-ctr",
        kdfparams=params,
        cipherparams=CipherParams(iv=iv),
    )


_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
