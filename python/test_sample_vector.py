"""Check Python's chain reader against the same public sample as the TypeScript tests."""

import json
import unittest
from pathlib import Path

from pegbit_witness import canonical, seal, verify_chain

ROOT = Path(__file__).resolve().parents[1]


class SampleVectorTests(unittest.TestCase):
    def test_console_sample_chain(self):
        with (ROOT / "console/sample/evidence.jsonl").open(encoding="utf-8") as source:
            entries = [json.loads(line) for line in source]
        vector = ROOT / "docs/vectors/console-sample.json"
        expected = json.loads(vector.read_text(encoding="utf-8"))["chain"]

        ok, count, reason = verify_chain(entries, ensure_ascii=False)
        self.assertTrue(ok, reason)
        self.assertEqual({
            "entries": count,
            "firstSeq": entries[0]["seal"]["seq"],
            "lastSeq": entries[-1]["seal"]["seq"],
            "firstHash": entries[0]["seal"]["hash"],
            "lastHash": entries[-1]["seal"]["hash"],
        }, expected)

        # The first non-ASCII summary is at sequence 2. No automatic mode switch.
        self.assertEqual(verify_chain(entries)[:2], (False, 2))

    def test_existing_python_log_keeps_its_original_hash(self):
        entry = seal({"summary": "café → tea"})
        self.assertEqual(
            entry["seal"]["hash"],
            "a9f2dbeb09f1a4cd09d1f32041dec5b3a6d37ebc6bf60a8e0313276a7a571e5f",
        )
        self.assertEqual(verify_chain([entry]), (True, 1, None))
        self.assertEqual(verify_chain([entry], ensure_ascii=False)[:2], (False, 0))

    def test_utf8_in_nested_keys_and_values(self):
        data = [{"clé": ["→", "🌍", "line\nbreak"]}]
        self.assertEqual(canonical(data, ensure_ascii=False), r'[{"clé":["→","🌍","line\nbreak"]}]')

    def test_unpaired_surrogate_reports_the_entry(self):
        entry = seal({"summary": "\ud800"})
        ok, index, reason = verify_chain([entry], ensure_ascii=False)
        self.assertFalse(ok)
        self.assertEqual(index, 0)
        self.assertIn("UTF-8", reason)
