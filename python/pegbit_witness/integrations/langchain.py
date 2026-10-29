"""
PegBit Witness — LangChain Callback Handler (Python)

```python
from pegbit_witness.integrations import WitnessCallbackHandler
from pegbit_witness import WitnessClient
from langchain_openai import ChatOpenAI

witness = WitnessClient(tenant_id="bank_corp", system_id="sys_loan_evaluator")
handler = WitnessCallbackHandler(witness)

llm = ChatOpenAI(callbacks=[handler])
```
"""

import time
from typing import Any, Dict, List, Optional
from ..client import WitnessClient
from ..canonical import canonical
from ..audit import sha256, seal


class WitnessCallbackHandler:
    """LangChain callback handler that cryptographically seals agent and tool steps."""

    def __init__(self, witness: WitnessClient):
        self.witness = witness
        self._start_times: Dict[str, float] = {}

    def on_llm_start(
        self, serialized: Dict[str, Any], prompts: List[str], *, run_id: Any, **kwargs: Any
    ) -> None:
        self._start_times[str(run_id)] = time.time()

    def on_llm_end(self, response: Any, *, run_id: Any, **kwargs: Any) -> None:
        key = str(run_id)
        start_time = self._start_times.pop(key, time.time())
        latency_ms = int((time.time() - start_time) * 1000)

        input_hash = sha256(canonical({"run_id": key, "event": "llm_start"}))
        output_str = str(response)
        output_hash = sha256(canonical(output_str))

        entry = {
            "traceId": key,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start_time)),
            "subjectId": self.witness.subject_id,
            "tenantId": self.witness.tenant_id,
            "operation": "agent_llm_step",
            "summary": f"LangChain LLM Step [{key[:8]}]",
            "outcome": "ok",
            "latencyMs": latency_ms,
            "payloadProof": {
                "inputHash": input_hash,
                "outputHash": output_hash,
            },
        }
        if self.witness.system_id:
            entry["systemId"] = self.witness.system_id

        self._record(entry)

    def on_tool_start(
        self, serialized: Dict[str, Any], input_str: str, *, run_id: Any, **kwargs: Any
    ) -> None:
        self._start_times[str(run_id)] = time.time()

    def on_tool_end(self, output: str, *, run_id: Any, **kwargs: Any) -> None:
        key = str(run_id)
        start_time = self._start_times.pop(key, time.time())
        latency_ms = int((time.time() - start_time) * 1000)

        input_hash = sha256(canonical({"run_id": key, "event": "tool_start"}))
        output_hash = sha256(canonical(str(output)))

        entry = {
            "traceId": key,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start_time)),
            "subjectId": self.witness.subject_id,
            "tenantId": self.witness.tenant_id,
            "operation": "agent_tool_call",
            "summary": f"LangChain Tool Call [{key[:8]}]",
            "outcome": "ok",
            "latencyMs": latency_ms,
            "payloadProof": {
                "inputHash": input_hash,
                "outputHash": output_hash,
            },
        }
        if self.witness.system_id:
            entry["systemId"] = self.witness.system_id

        self._record(entry)

    def on_llm_error(self, error: BaseException, *, run_id: Any, **kwargs: Any) -> None:
        key = str(run_id)
        start_time = self._start_times.pop(key, time.time())
        latency_ms = int((time.time() - start_time) * 1000)

        entry = {
            "traceId": key,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start_time)),
            "subjectId": self.witness.subject_id,
            "tenantId": self.witness.tenant_id,
            "operation": "agent_llm_step",
            "summary": f"LangChain Error: {error}",
            "outcome": "failed",
            "latencyMs": latency_ms,
            "payloadProof": {
                "inputHash": sha256(key),
                "outputHash": sha256(str(error)),
            },
        }
        if self.witness.system_id:
            entry["systemId"] = self.witness.system_id

        self._record(entry)

    def _record(self, entry: Dict[str, Any]) -> None:
        try:
            prev = self.witness.sink.last()
            sealed_entry = seal(entry, prev)
            self.witness.sink.append(sealed_entry)
        except Exception as e:
            if self.witness.strict_mode:
                raise e
            print(f"[Witness Warning] Sealing failed: {e}")
