# Security

## Reporting a problem

Found a way past Witness, or another security problem? Please do not open a public issue. Email info@pegbitstudio.com with the steps to repeat it and the version you used, and we will reply as soon as we can.

Never put real API keys, passwords or personal data in issues, pull requests or examples.

## What to expect from Witness

We assume attackers and AI agents have read this code. The main protections do not depend on it being secret: separation, human approval, private keys and settings, and a record that shows tampering.

Witness does not catch every prompt injection, does not control actions that never pass through it, and cannot contain an agent that has administrator rights on its machine. It has not had an independent security audit.

- What it does and does not stop, with a safe setup checklist: https://witness.pegbitstudio.com/security/
- Full separation guide: [docs/SEPARATION.md](docs/SEPARATION.md)

**Decoys:** the example decoy credentials in this repository are public. Plant your own.
