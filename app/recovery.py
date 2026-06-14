"""Offline keystore and vault decryption helpers.

The module implements the standard keystore envelope layout used by browser
wallets: a key derivation function (scrypt or pbkdf2), an AES-128-CTR cipher
section and an integrity MAC. Everything here is stdlib only and performs no
network access.
"""

