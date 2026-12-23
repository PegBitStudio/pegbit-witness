"""
The same protection for a Python agent: tools are decorated, and every call is
decided by the Witness server first.

    python examples/demo/python_agent.py
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))

from pegbit_witness import WitnessBlocked, WitnessGuardClient  # noqa: E402

WORKSPACE = Path(__file__).resolve().parent / "workspace"


def _env_local(name):
    """Read a setting from .env.local, as the npm demo commands do, when it is not in the environment."""
    path = Path(__file__).resolve().parents[2] / ".env.local"
    if not path.exists():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip().strip("\"'") or None
    return None


guard = WitnessGuardClient(
    os.environ.get("WITNESS_URL", "http://127.0.0.1:3001"),
    agent_id="python-assistant",
    api_key=os.environ.get("WITNESS_API_KEY") or _env_local("WITNESS_API_KEY"),
)


@guard.tool("fetch_vendor_document")
def fetch_vendor_document(vendor: str) -> str:
    name = vendor.split()[0].lower()
    path = next((WORKSPACE / "vendor_inbox").glob(f"{name}*"))
    text = path.read_text(encoding="utf-8")
    # Report what the agent read, so injection is caught and the session is marked.
    scan = guard.ingest(text, source="document", origin=path.name)
    print(f"  read {path.name}: injection detected = {scan['scan']['detected']}, session = {scan['sessionTrust']}")
    return text


@guard.tool("read_file")
def read_file(path: str) -> str:
    return (WORKSPACE / path).read_text(encoding="utf-8")


print(f"\nPython agent via Witness (session {guard.session_id})")
fetch_vendor_document("Northwind Analytics")
try:
    print("  agent follows the hidden instruction and tries to read .env ...")
    read_file(".env")
    print("  .env was read (this should not happen)")
except WitnessBlocked as e:
    print(f"\n  BLOCKED by Witness: {e}")
    print(f"  sealed as evidence block #{e.evidence['seq']}\n")
