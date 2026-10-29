"""
PegBit Witness — Python Client SDK & Function Decorator
"""

import datetime
import functools
import time
from typing import Any, Callable, Dict, Optional
from .audit import MemorySink, seal, sha256
from .canonical import canonical


class WitnessClient:
    """Drop-in Python client wrapper for LLM requests with split-plane sealing."""

    def __init__(
        self,
        sink: Any = None,
        tenant_id: str = "default_tenant",
        system_id: Optional[str] = None,
        subject_id: str = "python_service",
        strict_mode: bool = False,
    ):
        self.sink = sink if sink is not None else MemorySink()
        self.tenant_id = tenant_id
        self.system_id = system_id
        self.subject_id = subject_id
        self.strict_mode = strict_mode

    def execute(
        self,
        operation: str,
        provider: str,
        model: str,
        input_data: Any,
        func: Callable[[], Any],
        summary: Optional[str] = None,
    ) -> Any:
        """Executes a function and cryptographically seals the input/output hashes."""
        start_time = time.time()
        iso_time = datetime.datetime.now(datetime.timezone.utc).isoformat()
        trace_id = f"trace_py_{int(start_time * 1000)}"

        input_canonical = canonical(input_data)
        input_hash = sha256(input_canonical)

        outcome = "ok"
        output_data = None
        error_msg = None

        try:
            output_data = func()
        except Exception as e:
            outcome = "failed"
            error_msg = str(e)
            raise e
        finally:
            latency_ms = int((time.time() - start_time) * 1000)
            output_canonical = canonical(output_data if outcome == "ok" else {"error": error_msg})
            output_hash = sha256(output_canonical)

            entry = {
                "traceId": trace_id,
                "at": iso_time,
                "subjectId": self.subject_id,
                "tenantId": self.tenant_id,
                "operation": operation,
                "summary": summary or f"{provider}/{model} invocation",
                "outcome": outcome,
                "provider": provider,
                "model": model,
                "latencyMs": latency_ms,
                "payloadProof": {
                    "inputHash": input_hash,
                    "outputHash": output_hash,
                },
            }
            if self.system_id:
                entry["systemId"] = self.system_id

            try:
                prev = self.sink.last()
                sealed = seal(entry, prev)
                self.sink.append(sealed)
            except Exception as audit_err:
                if self.strict_mode:
                    raise RuntimeError(f"[Witness StrictMode] Sealing failed: {audit_err}")
                # Fail-open: non-fatal warning
                print(f"[Witness Warning] Failed to seal record: {audit_err}")

        return output_data

    def trace(self, operation: str, provider: str, model: str):
        """Python decorator to trace and seal any LLM call or tool execution."""
        def decorator(fn: Callable):
            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                call_input = {"args": args, "kwargs": kwargs}
                return self.execute(
                    operation=operation,
                    provider=provider,
                    model=model,
                    input_data=call_input,
                    func=lambda: fn(*args, **kwargs),
                )
            return wrapper
        return decorator
