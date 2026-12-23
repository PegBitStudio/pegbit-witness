"""
PegBit Witness — Python SDK Unit Test Suite
"""

import unittest
from pegbit_witness import (
    canonical,
    sha256,
    seal,
    verify_chain,
    MemorySink,
    WitnessClient,
    GENESIS,
)


class TestWitnessSDK(unittest.TestCase):

    def test_canonical_key_sorting(self):
        obj_a = {"z": 1, "a": 2, "m": {"y": "bar", "x": "foo"}}
        obj_b = {"a": 2, "m": {"x": "foo", "y": "bar"}, "z": 1}
        self.assertEqual(canonical(obj_a), canonical(obj_b))
        self.assertEqual(canonical(obj_a), '{"a":2,"m":{"x":"foo","y":"bar"},"z":1}')

    def test_rfc_8785_jcs_number_normalization(self):
        # Floats equal to integers must normalize without decimal point
        self.assertEqual(canonical({"score": 1.0}), '{"score":1}')
        self.assertEqual(canonical({"zero": -0.0}), '{"zero":0}')
        self.assertEqual(canonical({"rate": 0.25}), '{"rate":0.25}')

    def test_sealing_and_chain_verification(self):
        sink = MemorySink()
        for i in range(5):
            entry = {
                "traceId": f"trace_py_{i}",
                "at": "2026-10-28T18:00:00Z",
                "subjectId": "agent_alpha",
                "tenantId": "bank_tenant",
                "operation": "credit_score",
                "summary": f"Check {i}",
                "outcome": "ok",
            }
            prev = sink.last()
            sealed_entry = seal(entry, prev)
            sink.append(sealed_entry)

        # First entry check
        self.assertEqual(sink.entries[0]["seal"]["seq"], 0)
        self.assertEqual(sink.entries[0]["seal"]["prevHash"], GENESIS)

        # Verify clean chain
        ok, count, reason = verify_chain(sink.entries)
        self.assertTrue(ok)
        self.assertEqual(count, 5)
        self.assertIsNone(reason)

    def test_tamper_detection(self):
        sink = MemorySink()
        for i in range(4):
            entry = {"traceId": f"t_{i}", "at": "2026-10-28T18:00:00Z", "outcome": "ok"}
            sink.append(seal(entry, sink.last()))

        # Modify block 2 content
        sink.entries[2]["outcome"] = "tampered"
        ok, broken_at, reason = verify_chain(sink.entries)
        self.assertFalse(ok)
        self.assertEqual(broken_at, 2)
        self.assertIn("altered", reason.lower())

    def test_client_execute_and_decorator(self):
        sink = MemorySink()
        client = WitnessClient(sink=sink, tenant_id="health_tenant")

        # 1. client.execute test
        result = client.execute(
            operation="summarize_discharge",
            provider="anthropic",
            model="claude-3-5-sonnet",
            input_data={"patient_id": "P992", "notes": "Stable post-op"},
            func=lambda: {"summary": "Discharged with antibiotics."},
        )
        self.assertEqual(result["summary"], "Discharged with antibiotics.")
        self.assertEqual(len(sink.entries), 1)
        self.assertEqual(sink.entries[0]["outcome"], "ok")
        self.assertIn("inputHash", sink.entries[0]["payloadProof"])
        self.assertIn("outputHash", sink.entries[0]["payloadProof"])

        # 2. @client.trace decorator test
        @client.trace(operation="predict_risk", provider="openai", model="gpt-4o")
        def calculate_risk(score: int):
            return {"risk": "low" if score > 700 else "high"}

        risk_res = calculate_risk(750)
        self.assertEqual(risk_res["risk"], "low")
        self.assertEqual(len(sink.entries), 2)
        self.assertEqual(sink.entries[1]["seal"]["seq"], 1)

        ok, count, _ = verify_chain(sink.entries)
        self.assertTrue(ok)
        self.assertEqual(count, 2)

    def test_python_integrations_openai_and_langchain(self):
        from pegbit_witness.integrations import wrap_openai, WitnessCallbackHandler

        sink = MemorySink()
        witness = WitnessClient(sink=sink, tenant_id="fintech_tenant")

        # 1. Mock OpenAI
        class MockCompletions:
            def create(self, **kwargs):
                return {"choices": [{"message": {"content": "Loan Approved"}}]}

        class MockChat:
            completions = MockCompletions()

        class MockOpenAI:
            chat = MockChat()

        wrapped_client = wrap_openai(MockOpenAI(), witness)
        res = wrapped_client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": "Review"}])
        self.assertEqual(res["choices"][0]["message"]["content"], "Loan Approved")
        self.assertEqual(len(sink.entries), 1)

        # 2. Mock LangChain Callback
        handler = WitnessCallbackHandler(witness)
        handler.on_llm_start({"name": "ChatOpenAI"}, ["Evaluate loan"], run_id="run_999")
        handler.on_llm_end("Decision: Approved", run_id="run_999")

        self.assertEqual(len(sink.entries), 2)
        self.assertEqual(sink.entries[1]["operation"], "agent_llm_step")

        ok, count, _ = verify_chain(sink.entries)
        self.assertTrue(ok)
        self.assertEqual(count, 2)


if __name__ == "__main__":
    unittest.main()
