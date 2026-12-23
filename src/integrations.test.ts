/**
 * PegBit Witness — Framework Integrations Test Suite
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { memorySink } from "./audit.ts";
import { wrapOpenAI } from "./integrations/openai.ts";
import { WitnessLangChainCallback } from "./integrations/langchain.ts";
import { verifyEvidenceChain } from "./verifier.ts";

describe("1. TypeScript wrapOpenAI Integration", () => {
  it("transparently wraps chat.completions.create and seals the turn", async () => {
    const sink = memorySink();

    // Mock official OpenAI SDK client
    const mockOpenAIClient = {
      chat: {
        completions: {
          create: async (params: any) => {
            return {
              id: "chatcmpl_test_99",
              model: params.model,
              choices: [{ message: { role: "assistant", content: "Approved $100,000 credit" } }],
              usage: { prompt_tokens: 12, completion_tokens: 6, total_tokens: 18 },
            };
          },
        },
      },
    };

    const client = wrapOpenAI(mockOpenAIClient, {
      sink,
      tenantId: "meridian_bank",
      systemId: "sys_underwriting",
    });

    const response = await client.chat.completions.create({
      model: "gpt-4o",
      messages: [{ role: "user", content: "Evaluate loan A-1" }],
    });

    assert.equal(response.choices[0]!.message.content, "Approved $100,000 credit");
    
    // Brief async wait for non-blocking seal
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(sink.entries.length, 1);
    const sealed = sink.entries[0]!;
    assert.equal(sealed.model, "gpt-4o");
    assert.equal(sealed.usage?.totalTokens, 18);
    assert.equal(sealed.outcome, "ok");

    const verification = await verifyEvidenceChain(sink.entries);
    assert.equal(verification.ok, true);
  });

  it("transparently intercepts streaming completions", async () => {
    const sink = memorySink();

    // Mock streaming OpenAI call returning AsyncIterable
    const mockStreamingClient = {
      chat: {
        completions: {
          create: async (params: any) => {
            async function* chunkGenerator() {
              yield { id: "1", choices: [{ delta: { content: "Loan " } }] };
              yield { id: "2", choices: [{ delta: { content: "approved" } }] };
            }
            return chunkGenerator();
          },
        },
      },
    };

    const client = wrapOpenAI(mockStreamingClient, {
      sink,
      tenantId: "meridian_bank",
    });

    const stream = await client.chat.completions.create({
      model: "gpt-4o",
      stream: true,
      messages: [{ role: "user", content: "Status" }],
    });

    const collected: string[] = [];
    for await (const chunk of stream) {
      collected.push(chunk.choices[0].delta.content);
    }

    assert.equal(collected.join(""), "Loan approved");

    // The record is sealed after the stream ends; wait for it, not for a fixed time.
    for (let i = 0; i < 500 && sink.entries.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }

    assert.equal(sink.entries.length, 1);
    assert.equal(sink.entries[0]!.operation, "chat_stream");
    assert.equal(sink.entries[0]!.outcome, "ok");

    const verification = await verifyEvidenceChain(sink.entries);
    assert.equal(verification.ok, true);
  });
});

describe("2. TypeScript WitnessLangChainCallback", () => {
  it("captures LLM execution and tool calls into the evidence chain", async () => {
    const sink = memorySink();
    const callback = new WitnessLangChainCallback({
      sink,
      tenantId: "health_tenant",
      systemId: "sys_clinical_agent",
    });

    const runId = "run_step_101";

    // Simulate LangChain agent thought step
    await callback.handleLLMStart({ name: "ChatAnthropic" }, ["Patient triage check"], runId);
    await callback.handleLLMEnd({
      generations: [[{ text: "Prescribe amoxicillin 500mg" }]],
      llmOutput: { tokenUsage: { totalTokens: 45, promptTokens: 30, completionTokens: 15 } },
    }, runId);

    // Simulate LangChain tool invocation (e.g. EHR database query)
    const toolRunId = "run_tool_202";
    await callback.handleToolStart({ name: "query_ehr_database" }, "Patient ID P-90", toolRunId);
    await callback.handleToolEnd("Allergies: None recorded.", toolRunId);

    await new Promise((r) => setTimeout(r, 20));

    assert.equal(sink.entries.length, 2);
    assert.equal(sink.entries[0]!.operation, "agent_llm_step");
    assert.equal(sink.entries[0]!.usage?.totalTokens, 45);
    assert.equal(sink.entries[1]!.operation, "agent_tool_call");

    const verification = await verifyEvidenceChain(sink.entries);
    assert.equal(verification.ok, true);
  });
});
