"""
PegBit Witness — OpenAI Drop-in SDK Wrapper (Python)

Wraps official OpenAI client with zero code refactoring:
```python
from openai import OpenAI
from pegbit_witness.integrations import wrap_openai
from pegbit_witness import WitnessClient

client = wrap_openai(OpenAI(), WitnessClient(tenant_id="bank_corp"))
response = client.chat.completions.create(model="gpt-4o", messages=[...])
```
"""

import time
from typing import Any
from ..client import WitnessClient
from ..canonical import canonical
from ..audit import sha256


class OpenAIProxyWrapper:
    """Transparent proxy wrapper for the OpenAI client."""

    def __init__(self, target_client: Any, witness: WitnessClient):
        self._target = target_client
        self._witness = witness

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._target, name)
        if name == "chat":
            return ChatProxy(attr, self._witness)
        return attr


class ChatProxy:
    def __init__(self, chat_target: Any, witness: WitnessClient):
        self._chat = chat_target
        self._witness = witness

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._chat, name)
        if name == "completions":
            return CompletionsProxy(attr, self._witness)
        return attr


class CompletionsProxy:
    def __init__(self, comp_target: Any, witness: WitnessClient):
        self._comp = comp_target
        self._witness = witness

    def create(self, *args, **kwargs) -> Any:
        model = kwargs.get("model", "openai_unknown")
        start_time = time.time()
        input_hash = sha256(canonical({"args": args, "kwargs": kwargs}))

        outcome = "ok"
        output_data = None
        error_msg = None

        try:
            output_data = self._comp.create(*args, **kwargs)
            return output_data
        except Exception as e:
            outcome = "failed"
            error_msg = str(e)
            raise e
        finally:
            latency_ms = int((time.time() - start_time) * 1000)
            
            # Extract text/dict representation if possible
            output_repr = None
            if output_data and hasattr(output_data, "model_dump"):
                try:
                    output_repr = output_data.model_dump()
                except Exception:
                    output_repr = str(output_data)
            else:
                output_repr = str(output_data) if outcome == "ok" else {"error": error_msg}

            output_hash = sha256(canonical(output_repr))

            entry = {
                "traceId": f"py_openai_{int(start_time * 1000)}",
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start_time)),
                "subjectId": self._witness.subject_id,
                "tenantId": self._witness.tenant_id,
                "operation": "chat_completion",
                "summary": f"OpenAI {model} Execution",
                "outcome": outcome,
                "provider": "openai",
                "model": model,
                "latencyMs": latency_ms,
                "payloadProof": {
                    "inputHash": input_hash,
                    "outputHash": output_hash,
                },
            }
            if self._witness.system_id:
                entry["systemId"] = self._witness.system_id

            try:
                prev = self._witness.sink.last()
                from ..audit import seal
                sealed = seal(entry, prev)
                self._witness.sink.append(sealed)
            except Exception as e:
                if self._witness.strict_mode:
                    raise e
                print(f"[Witness Warning] Sealing failed: {e}")


def wrap_openai(client: Any, witness: WitnessClient) -> Any:
    """Wraps an OpenAI client instance with automated cryptographic sealing."""
    return OpenAIProxyWrapper(client, witness)
