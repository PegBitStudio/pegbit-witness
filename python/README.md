# PegBit Witness™ (Python SDK)

The tamper-evident evidence and control layer for enterprise AI.

## Installation

> **Status:** not yet published to PyPI. Until it is, install from this repository:
> `pip install ./python`

```bash
pip install pegbit-witness   # once published
```

## Quickstart

### 1. Function Decorator Tracing
```python
from pegbit_witness import WitnessClient, FileAppendSink

sink = FileAppendSink("./data/evidence.jsonl")
witness = WitnessClient(sink=sink, tenant_id="bank_corp", system_id="sys_underwriter_v1")

@witness.trace(operation="credit_decision", provider="anthropic", model="claude-3-5-sonnet")
def evaluate_loan(applicant_id: str, amount: float):
    return {"decision": "APPROVED", "rate": "6.8%"}
```

### 2. OpenAI Transparent Wrapper
```python
from pegbit_witness.integrations.openai import wrap_openai
from openai import OpenAI

client = wrap_openai(OpenAI(), system_id="claims-copilot-v1")

response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Adjudicate claim #4912"}]
)
```

### 3. LangChain / LangGraph Callback
```python
from pegbit_witness.integrations.langchain import WitnessLangChainCallbackHandler

handler = WitnessLangChainCallbackHandler(system_id="langchain-agent-v1")
llm = ChatOpenAI(callbacks=[handler])
```

### 4. Guard Tool Calls (detect, block, ask a person)
Connects your agent to a Witness server. Every tool call is decided before it runs; blocked calls raise `WitnessBlocked` and never execute. If the server cannot be reached, the tool does not run (`WitnessUnavailable`).

```python
from pegbit_witness import WitnessGuardClient, WitnessBlocked

guard = WitnessGuardClient("http://localhost:3001", agent_id="claims-bot", api_key="...")

@guard.tool("send_email")
def send_email(to: str, subject: str, body: str) -> str:
    ...

# Report what the agent reads, so prompt injection is caught and the session is marked untrusted
guard.ingest(fetched_page, source="web", origin=url)

try:
    send_email(to="team@bank.example", subject="Summary", body="...")  # may wait for approval on the dashboard
except WitnessBlocked as e:
    print(e, e.evidence)  # the refusal is already sealed as evidence
```

The agent ID must be listed in the server's policy file with the tools it may use.

## Features
- **Guarded Tool Calls:** Prompt-injection scanning, per-agent tool policy, human approval and kill switch, decided by the Witness server before each call.
- **Deterministic Canonicalization:** Full RFC 8785 parity with TypeScript engine.
- **Fail-Open Recording:** `WitnessClient` sealing never blocks user requests (`strict_mode=True` to fail instead). Guarded tool calls fail closed.
- **Zero-Knowledge Split-Plane:** Raw PII stays in your VPC; only canonical hashes leave.
