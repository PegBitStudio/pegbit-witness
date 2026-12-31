# Taking evidence out: bundles, verification and research exports

Evidence is only as useful as the proof that goes with it. This page says how to export it so the proof cannot be left behind, and how to check it.

## Why "chain intact" is not enough

The hash chain shows that no entry was edited, removed or reordered **inside the file**. It cannot show that the **ending was cut off**, or that **the whole file was re-sealed** by someone who had it. Only the timestamp receipts (the "anchors") can: each fixes a batch of entries to a time, signed by an outside time authority, and the receipts chain to each other.

So `witness verify` now needs the receipts.

## Checking evidence

```
witness verify evidence.jsonl                 # anchors.jsonl is read from the same folder
witness verify evidence.jsonl --anchors a.jsonl
witness verify evidence-bundle.json           # a bundle carries its own receipts
witness verify evidence.jsonl --chain-only    # checks the chain only, and says it proves less
```

| Exit code | Meaning |
|---|---|
| 0 | Chain intact, and every timestamp receipt matches |
| 1 | Verification failed: an edit, a broken chain, a receipt that does not match, or an ending that was cut off |
| 3 | **No timestamp receipts were found.** Not a pass. Add `--chain-only` only if you accept the weaker check |

A cut-off ending is caught when the receipts cover entries beyond where the file ends. If someone cuts the file **and** the receipts together, only receipts kept somewhere else (the write-once copies, `--copies`) can show it.

### Check the console sample offline

From the repository root, run the verifier on the [sample evidence](../console/sample/evidence.jsonl)
and its [receipt](../console/sample/anchors.jsonl). Both files are already in the checkout.

```sh
node --experimental-strip-types src/cli.ts verify console/sample/evidence.jsonl
```

Expect exit code 0, 49 entries (sequence 0 through 48), one verified DigiCert timestamp
and zero entries waiting for a timestamp. No new timestamp request is needed.

If you are comparing another reader, use the [expected results](vectors/console-sample.json).
Check the chain first, then the receipt and timestamp. The third entry (sequence 2)
contains a literal `→`. The TypeScript writer hashes its UTF-8 bytes, so spelling it as `\u2192`
in the serialized hash input changes the result. The timestamp's `genTime` comes from
the signed token. The writer records `anchoredAt` using its own clock.

## Timestamping without a server (workstation runs)

```
witness anchor evidence.jsonl                    # real receipts from a public time authority, written to anchors.jsonl
witness anchor evidence.jsonl --offline          # a local development timestamp: not proof to a third party
witness watch ./src --anchor-every 5             # the sentinel timestamps every 5 minutes and when stopped
```

`witness anchor` refuses to timestamp a chain that is already broken, refuses to add to receipts that do not match the evidence, and writes nothing if the time authority cannot be reached. It never falls back to a development timestamp unless you pass `--offline`.

## Evidence bundles

A bundle is the evidence **and** its receipts in one JSON file, so they cannot be separated on the way to an auditor.

- **Console:** **Export evidence** downloads a bundle of the **whole** chain (not just what the page has loaded). The export is sealed in the evidence ("exported the evidence as a bundle"), so the copy itself shows that it was taken.
- **Command line:** `witness export-bundle evidence.jsonl [--anchors anchors.jsonl] [--out file.json]`. It refuses to leave the receipts behind unless you pass `--no-anchors`, and then the bundle says so.
- **API:** `GET /api/export/bundle` (any console role; agent keys are refused).

Format (`version` 1):

```
{
  "format": "pegbit-witness-evidence-bundle", "version": 1,
  "createdAt": "…", "product": "1.5.0", "workspace": "…",
  "manifest": { "entries": N, "firstSeq": 0, "lastSeq": N-1, "lastHash": "…",
                "anchors": M, "anchorsExpected": true },
  "evidence": [ …sealed entries, in order… ],
  "anchors":  [ …timestamp receipts, in order… ]
}
```

The manifest claims nothing: the reader recomputes everything. It exists so that a bundle that has had entries or receipts taken out, or whose chain ends somewhere else than it says, is refused with a plain reason. A bundle with no receipts (a brand-new chain, or `--no-anchors`) is held to the same rule as a plain file: exit code 3 unless `--chain-only`.

## Research exports

`witness research-export <evidence.jsonl or bundle.json> [--out report.json] [--chain-only]` turns a real chain into numbers you can report, without handing over the file.

**In it:** counts, the event types Witness itself writes, decisions, whole days (never times of day), how many distinct subjects, tools and models (counts only), the first and last chain hash, and whether the chain and its receipts verify (including a cut-off ending).

**Left out on purpose:** file names and paths; agent, tool, subject, model, workspace and organisation names; summaries and excerpts; personal-data fingerprints; content hashes; times of day. Unusual event names are reported as `other`.

It exits with 1 if the chain does not verify, so a broken chain cannot slip into a report quietly (the numbers are still written, with the problems listed).

## Not covered yet

The browser verifier page checks files, not bundles. The repeatable crash and tamper test is in `bench/` (see its README). A standalone open verifier with a broader set of test vectors, consistency proofs between checkpoints, signing-key rotation and revocation, an independent second witness and a hash-only mode are separate pieces of work.
