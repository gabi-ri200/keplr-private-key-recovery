import json
import unittest

from app.main import run
from app.recovery import (
    RecoveryError,
    build_keystore,
    decrypt_keystore,
    parse_keystore,
