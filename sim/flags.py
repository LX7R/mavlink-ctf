#!/usr/bin/env python3
"""
flags.py -- flag derivation for the range.

Flags are derived, not stored. A flag is an HMAC over the objective id keyed by
a range seed, so:

  * every objective has exactly one correct flag per seed,
  * the default seed ("public") makes flags reproducible, which is what lets CI
    assert on them,
  * an instructor can re-key the whole range with CTF_SEED=<anything> and hand
    out a box nobody can pre-solve by reading this file.

A flag only ever leaves the vehicle on the wire, inside a MAVLink STATUSTEXT
(message id 253). It is never printed by the vehicle and never written to disk.
If you want the flag you have to be receiving the vehicle's telemetry -- which
is the entire lesson about an unauthenticated downlink.
"""
from __future__ import annotations

import hashlib
import hmac
import os

FLAG_PREFIX = "MAVCTF"
DEFAULT_SEED = "public"


def range_seed() -> str:
    """The key the whole range is flagged with."""
    return os.environ.get("CTF_SEED", DEFAULT_SEED)


def flag_for(objective_id: str, seed: str | None = None) -> str:
    """MAVCTF{<objective-id>_<12 hex>} -- fits in a 50-char STATUSTEXT."""
    key = (seed if seed is not None else range_seed()).encode()
    digest = hmac.new(key, objective_id.encode(), hashlib.sha256).hexdigest()
    return f"{FLAG_PREFIX}{{{objective_id}_{digest[:12]}}}"


def is_flag(text: str) -> bool:
    return FLAG_PREFIX + "{" in text


def extract_flag(text: str) -> str | None:
    """Pull a flag out of arbitrary text (e.g. a STATUSTEXT payload)."""
    start = text.find(FLAG_PREFIX + "{")
    if start == -1:
        return None
    end = text.find("}", start)
    if end == -1:
        return None
    return text[start:end + 1]
