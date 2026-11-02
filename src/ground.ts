/**
 * PegBit Witness — Witness Ground (Rung 3: Deterministic Citation & Knowledge Grounding)
 * 
 * Implements Rung 3 of the 5-Rung Enterprise Ladder and .kiro Req 9.3:
 * 1. Deterministically verifies that model claims are supported by authorized knowledge sources
 * 2. Catches fabricated citations and hallucinated quotes
 * 3. Enforces confidence thresholds: answers lacking evidence are flagged or safely quarantined
 * 4. Binds verified citation hashes into PayloadProof.contextHashes so later changes are detectable
 */

import { canonical, sha256 } from "./audit.ts";

export interface KnowledgeDocument {
  readonly documentId: string;
  readonly label: string;
  readonly text: string;
  readonly version?: string;
}

export interface ClaimCitation {
  readonly documentId: string;
  readonly quote: string;
}

export interface GroundingRequest {
  readonly answer: string;
  readonly citations: readonly ClaimCitation[];
  readonly sources: readonly KnowledgeDocument[];
  /** Minimum proportion of verified citations required to pass (default: 0.8) */
  readonly confidenceThreshold?: number;
}

export interface CitationVerificationDetail {
  readonly documentId: string;
  readonly quote: string;
  readonly verified: boolean;
  readonly documentFound: boolean;
  readonly failureReason?: string;
}

export interface GroundingVerdict {
  readonly isGrounded: boolean;
  readonly score: number; // 0.0 to 1.0
  readonly totalCitations: number;
  readonly verifiedCitations: number;
  readonly details: readonly CitationVerificationDetail[];
  readonly contextHashes: readonly string[];
  readonly sanitizedAnswer: string;
  readonly verdictHash: string;
}

function normalize(text: string): string {
  return text
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Deterministically checks that all citations in a model answer exist in the declared source documents.
 */
export async function verifyGrounding(request: GroundingRequest): Promise<GroundingVerdict> {
  const threshold = request.confidenceThreshold ?? 0.8;
  const docMap = new Map<string, KnowledgeDocument>();
  const contextHashes: string[] = [];

  for (const doc of request.sources) {
    docMap.set(doc.documentId, doc);
    contextHashes.push(await sha256(canonical({ id: doc.documentId, text: doc.text })));
  }

  const details: CitationVerificationDetail[] = [];
  let verifiedCount = 0;

  for (const citation of request.citations) {
    const doc = docMap.get(citation.documentId);
    if (!doc) {
      details.push({
        documentId: citation.documentId,
        quote: citation.quote,
        verified: false,
        documentFound: false,
        failureReason: `Document '${citation.documentId}' was not found in authorized knowledge set.`,
      });
      continue;
    }

    const normDoc = normalize(doc.text);
    const normQuote = normalize(citation.quote);

    if (normDoc.includes(normQuote)) {
      verifiedCount++;
      details.push({
        documentId: citation.documentId,
        quote: citation.quote,
        verified: true,
        documentFound: true,
      });
    } else {
      details.push({
        documentId: citation.documentId,
        quote: citation.quote,
        verified: false,
        documentFound: true,
        failureReason: `Quoted sentence does not exist in authorized document '${doc.label}'.`,
      });
    }
  }

  const total = request.citations.length;
  // If zero citations provided for an answer that requires citations, score is 0
  const score = total > 0 ? verifiedCount / total : request.sources.length === 0 ? 1.0 : 0.0;
  const isGrounded = score >= threshold && total > 0;

  // Sanitized answer: if ungrounded, returns safe fallback rather than hallucination
  const sanitizedAnswer = isGrounded
    ? request.answer
    : "INSUFFICIENT_EVIDENCE: The generated answer contained unverified or fabricated citations and was quarantined under enterprise policy.";

  const baseVerdict = {
    isGrounded,
    score: Math.round(score * 100) / 100,
    totalCitations: total,
    verifiedCitations: verifiedCount,
    details,
    contextHashes,
    sanitizedAnswer,
  };

  const verdictHash = await sha256(canonical(baseVerdict));

  return {
    ...baseVerdict,
    verdictHash,
  };
}
