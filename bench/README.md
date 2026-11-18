# Tamper and crash bench

A repeatable test of what happens to the evidence chain and its timestamp receipts when things go wrong.

```
node --experimental-strip-types bench/tamper-bench.ts [--runs 10] [--seed 1] [--out results.json]
npm run bench
```

Each scenario runs `--runs` times (default 10) with different random parameters. A seed makes a run repeatable. The results are written as JSON (default `bench/results/tamper-bench-<date>.json`), failures included, so they can be published as they are. The exit code is 1 if any run FAILED.

| Scenario | What is done | What should happen |
|---|---|---|
| `crash_sigkill` | A writer is killed (SIGKILL) in the middle of writing, then restarted | No acknowledged entry is lost, the chain verifies, the next entry continues it |
| `truncation_inside_receipts` | The ending is cut off, inside the range a timestamp receipt covers | `witness verify` fails |
| `truncation_after_last_receipt` | Only entries newer than the last receipt are cut off | **Not detectable from the files** (expected limit) |
| `reorder_two_entries`, `edit_one_entry` | Two entries swapped; one entry edited | The chain breaks |
| `reseal_chain_genuine_receipt` | A forger re-seals the whole chain; the real DigiCert receipt is kept | The chain looks consistent, the receipt does not match, verify fails |
| `reseal_and_retimestamp_locally` | The forger also re-timestamps with a local development timestamp | Passes the arithmetic, but is flagged as an unsigned development timestamp |
| `fork_before_last_receipt` | A copy is rewritten from before the last receipt | Verify fails against the receipt |
| `fork_after_last_receipt` | Two histories diverge after the last receipt | **Not detectable from the files** (expected limit) |
| `host_rewrite_and_delete_receipts` | The evidence is rewritten and the receipts deleted | Verify refuses (exit 3) |
| `host_consistent_cut_of_evidence_and_receipts` | Evidence and receipts are cut together, consistently | **Not detectable from the host's own files**; only receipt copies kept off the server expose it |

Outcomes: `detected`, `expected_limit` (damage that cannot be seen with the files given, listed so it is never mistaken for a pass), and `FAILED`.

What this does **not** test: power loss (SIGKILL leaves the operating system's cache intact), a compromised time authority, or a compromised signing key. Timestamps here are local development timestamps; two scenarios use the real DigiCert receipt that ships with the console sample.
