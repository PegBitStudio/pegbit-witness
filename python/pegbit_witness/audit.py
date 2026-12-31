"""
PegBit Witness — Cryptographic Sealing and Verification Engine for Python
"""

import hashlib
import json
import os
from typing import Any, Dict, List, Optional, Tuple
from .canonical import canonical

GENESIS = "genesis"


def sha256(text: str) -> str:
    """Computes SHA-256 hexadecimal digest of UTF-8 encoded string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_entry(
    entry: Dict[str, Any], seq: int, prev_hash: str, *, ensure_ascii: bool = True
) -> str:
    """Calculates the tamper-evident hash covering content, sequence, and prev_hash."""
    wrapper = {"entry": entry, "seq": seq, "prevHash": prev_hash}
    return sha256(canonical(wrapper, ensure_ascii=ensure_ascii))


def seal(entry: Dict[str, Any], previous: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Seals an event dictionary onto the end of an evidence chain."""
    prev_seal = previous.get("seal", {}) if previous else {}
    seq = (prev_seal.get("seq", -1) + 1) if previous else 0
    prev_hash = prev_seal.get("hash", GENESIS) if previous else GENESIS

    # Ensure entry does not include a stale seal in its content
    content = {k: v for k, v in entry.items() if k != "seal"}
    entry_hash = hash_entry(content, seq, prev_hash)

    sealed = dict(content)
    sealed["seal"] = {
        "seq": seq,
        "prevHash": prev_hash,
        "hash": entry_hash,
    }
    return sealed


def verify_chain(
    entries: List[Dict[str, Any]], *, ensure_ascii: bool = True
) -> Tuple[bool, int, Optional[str]]:
    """
    Verify a chain using one string encoding throughout. Use ensure_ascii=False
    for writers that hash literal Unicode, including the TypeScript console sample.
    Returns: (is_valid, count_on_success_or_index_on_failure, failure_reason)
    """
    if not entries:
        return True, 0, None

    previous = None

    for i, e in enumerate(entries):
        seal_data = e.get("seal")
        if not seal_data:
            return False, i, f"Block at index {i} is missing 'seal' block"

        expected_seq = (previous["seal"]["seq"] + 1) if previous else 0
        expected_prev = previous["seal"]["hash"] if previous else GENESIS

        if seal_data.get("seq") != expected_seq:
            return False, i, f"Sequence gap at index {i}: expected {expected_seq}, found {seal_data.get('seq')}"

        if seal_data.get("prevHash") != expected_prev:
            return False, i, f"prevHash mismatch at index {i}: chain severed or spliced"

        content = {k: v for k, v in e.items() if k != "seal"}
        try:
            computed_hash = hash_entry(
                content, seal_data["seq"], seal_data["prevHash"], ensure_ascii=ensure_ascii
            )
        except UnicodeEncodeError:
            return False, i, f"Entry at index {i} cannot be encoded as UTF-8"
        if computed_hash != seal_data.get("hash"):
            return False, i, f"Content hash mismatch at index {i}: entry altered after sealing"

        previous = e

    return True, len(entries), None


class MemorySink:
    """In-memory append-only sink for tests and lightweight usage."""

    def __init__(self):
        self.entries: List[Dict[str, Any]] = []

    def last(self) -> Optional[Dict[str, Any]]:
        return self.entries[-1] if self.entries else None

    def append(self, entry: Dict[str, Any]) -> None:
        self.entries.append(entry)


class FileAppendSink:
    """Durable append-only JSONL file sink."""

    def __init__(self, file_path: str):
        self.file_path = os.path.abspath(file_path)
        os.makedirs(os.path.dirname(self.file_path), exist_ok=True)
        self._last_entry: Optional[Dict[str, Any]] = None
        self._load_last()

    def _load_last(self) -> None:
        if not os.path.exists(self.file_path):
            return
        with open(self.file_path, "r", encoding="utf-8") as f:
            for line in f:
                line_str = line.strip()
                if line_str:
                    try:
                        self._last_entry = json.loads(line_str)
                    except json.JSONDecodeError:
                        pass

    def last(self) -> Optional[Dict[str, Any]]:
        return self._last_entry

    def append(self, entry: Dict[str, Any]) -> None:
        expected_seq = (self._last_entry["seal"]["seq"] + 1) if self._last_entry else 0
        expected_prev = self._last_entry["seal"]["hash"] if self._last_entry else GENESIS

        seq = entry["seal"]["seq"]
        prev_hash = entry["seal"]["prevHash"]

        if seq != expected_seq or prev_hash != expected_prev:
            raise ValueError(f"Cannot append out-of-order block (expected seq {expected_seq}, got {seq})")

        with open(self.file_path, "a", encoding="utf-8") as f:
            f.write(canonical(entry) + "\n")

        self._last_entry = entry
