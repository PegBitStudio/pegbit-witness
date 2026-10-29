# PegBit Witness™ (Python SDK)

The Cryptographic Evidence & Non-Repudiation Layer for Enterprise AI.

## Installation

```bash
pip install pegbit-witness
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

## Features
- **Deterministic Canonicalization:** Full RFC 8785 parity with TypeScript engine.
- **Fail-Open Resilience:** Background asynchronous sealing never blocks user requests.
- **Zero-Knowledge Split-Plane:** Raw PII stays in your VPC; only canonical hashes leave.
