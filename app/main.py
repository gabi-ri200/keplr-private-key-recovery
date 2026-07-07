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

