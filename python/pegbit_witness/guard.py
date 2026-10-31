"""
PegBit Witness — Guard client for Python agents.

Connects a Python agent (LangChain, CrewAI, LlamaIndex, plain code) to a
Witness server's tool gateway. Before each tool call the server decides
allow, ask a person, or block, and seals the decision; a blocked call raises
WitnessBlocked and the tool never runs. Content the agent reads is reported
so prompt injection is caught and the session's trust is tracked.

Standard library only.

    guard = WitnessGuardClient("http://witness.internal:3001", agent_id="claims-bot", api_key=...)

    @guard.tool("send_email")
    def send_email(to: str, subject: str, body: str) -> str:
        ...

    guard.ingest(fetched_page, source="web", origin=url)
    send_email(to="team@bank.example", subject="Summary", body="...")  # decided first
"""

import functools
import inspect
import json
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Callable, Dict, Optional

from .audit import sha256
from .canonical import canonical


class WitnessBlocked(Exception):
    """Raised when Witness refuses a tool call. The refusal is already sealed as evidence."""

    def __init__(self, tool: str, verdict: Dict[str, Any], evidence: Optional[Dict[str, Any]] = None):
        self.tool = tool
        self.verdict = verdict
        self.evidence = evidence
        reasons = "; ".join(f.get("description", "") for f in verdict.get("findings", []))
        super().__init__(f"Witness blocked {tool}: {reasons or 'policy'}")


class WitnessUnavailable(Exception):
    """Raised when the Witness server cannot be reached. Fail closed: the tool does not run."""


class WitnessGuardClient:
    """Asks a Witness server before each tool call and reports what the agent reads."""

    def __init__(
        self,
        base_url: str,
        agent_id: str,
        session_id: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: float = 150.0,
    ):
        # The timeout is long on purpose: a decision can wait for a person's approval.
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.session_id = session_id or f"sess_py_{uuid.uuid4().hex[:12]}"
        self.api_key = api_key
        self.timeout = timeout

    def _post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=json.dumps(body).encode("utf-8"), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                return json.loads(res.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as e:
            payload = json.loads(e.read().decode("utf-8") or "{}")
            if e.code == 403 and "verdict" in payload:
                raise WitnessBlocked(body.get("tool", "tool"), payload["verdict"], payload.get("evidence")) from None
            raise WitnessUnavailable(f"Witness returned HTTP {e.code}: {payload}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise WitnessUnavailable(f"Cannot reach Witness at {self.base_url}: {e}") from None

    def ingest(self, text: str, source: str = "document", origin: str = "unknown", trusted: Optional[bool] = None) -> Dict[str, Any]:
        """Report content the agent is about to read. Returns the injection scan and session trust."""
        body: Dict[str, Any] = {
            "agentId": self.agent_id,
            "sessionId": self.session_id,
            "source": source,
            "origin": origin,
            "text": text,
        }
        if trusted is not None:
            body["trusted"] = trusted
        return self._post("/v1/guard/ingest", body)

    def decide(self, tool: str, args: Any) -> Dict[str, Any]:
        """Ask before a tool call. Returns the verdict, or raises WitnessBlocked."""
        return self._post("/v1/guard/decide", {"agentId": self.agent_id, "sessionId": self.session_id, "tool": tool, "args": args})

    def report_result(self, tool: str, args: Any, ok: bool, output: Any = None, error: Optional[str] = None, latency_ms: Optional[int] = None) -> Dict[str, Any]:
        """Seal the outcome of a tool call. Only hashes leave the agent."""
        body: Dict[str, Any] = {
            "agentId": self.agent_id,
            "sessionId": self.session_id,
            "tool": tool,
            "ok": ok,
            "inputHash": sha256(canonical(args)),
        }
        if ok:
            body["outputHash"] = sha256(output if isinstance(output, str) else canonical(output))
        if error:
            body["error"] = error
        if latency_ms is not None:
            body["latencyMs"] = latency_ms
        return self._post("/v1/guard/result", body)

    def run(self, tool: str, args: Dict[str, Any], func: Callable[..., Any]) -> Any:
        """Decide, run and record one tool call. The tool runs only if Witness allows it."""
        self.decide(tool, args)
        start = time.time()
        try:
            output = func(**args)
        except Exception as e:
            self.report_result(tool, args, ok=False, error=str(e), latency_ms=int((time.time() - start) * 1000))
            raise
        self.report_result(tool, args, ok=True, output=output, latency_ms=int((time.time() - start) * 1000))
        return output

    def tool(self, name: Optional[str] = None) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator: every call to the function goes through Witness first."""

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = name or func.__name__
            signature = inspect.signature(func)

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                return self.run(tool_name, dict(bound.arguments), func)

            return wrapper

        return decorator
