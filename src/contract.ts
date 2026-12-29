/**
 * PegBit Witness — Core Domain Contracts and Data Models
 * 
 * Conforms to the Witness AI Audit Readiness Specification
 * and the Zero-Trust Split-Plane Evidence Model.
 */

// ─────────────────────────────────────────────────────────────────────────────
// 1. OPERATIONAL AUDIT EVIDENCE (MODULE 1: RECORD)
// ─────────────────────────────────────────────────────────────────────────────

export interface AuditSource {
  readonly documentId: string;
  readonly label: string;
  readonly hash?: string;
  readonly uri?: string;
}

export interface PayloadProof {
  /** SHA-256 of canonical input (prompt / context) */
  readonly inputHash: string;
  /** SHA-256 of canonical model output (completion) */
  readonly outputHash: string;
  /** Hashes of retrieved knowledge chunks / citations (RAG) */
  readonly contextHashes?: readonly string[];
  /** Redacted PII field identifiers */
  readonly redactedFields?: readonly string[];
  /** URI pointer to vault you manage (e.g. s3://...) */
  readonly payloadUri?: string;
}

export interface ActionMetadata {
  readonly toolName?: string;
  readonly toolInputHash?: string;
  readonly toolOutputHash?: string;
  readonly humanApproval?: {
    readonly approverId: string;
    readonly approvedAt: string;
    readonly signature: string;
  };
}

export interface AuditEntry {
  readonly traceId: string;
  /** ISO 8601 UTC timestamp of the interaction */
  readonly at: string;
  /** User or service subject making the request */
  readonly subjectId: string;
  /** Organization or tenant identifier */
  readonly tenantId: string;
  /** Optional link to AI System Inventory Record */
  readonly systemId?: string;
  /** Specific operation: 'ask', 'prompt_completion', 'tool_call', 'refusal', 'system_intervention' */
  readonly operation: string;
  /** Brief human-readable summary */
  readonly summary: string;
  /** Knowledge sources referenced */
  readonly sources?: readonly AuditSource[];
  /** Execution outcome: 'ok', 'refusal', 'flagged', 'failed' */
  readonly outcome: "ok" | "refusal" | "flagged" | "failed" | string;
  
  // Model & Performance Telemetry
  readonly provider?: "openai" | "anthropic" | "google" | "custom" | string;
  readonly model?: string;
  readonly latencyMs?: number;
  readonly usage?: {
    readonly promptTokens: number;
    readonly completionTokens: number;
    readonly totalTokens: number;
  };

  // Zero-Trust Split-Plane Proofs
  readonly payloadProof?: PayloadProof;
  readonly actionMetadata?: ActionMetadata;

  /** Source-specific detail (e.g. file sentinel path and line counts). Sealed with the entry. */
  readonly metadata?: Readonly<Record<string, unknown>>;

  /** Detection and enforcement result, written by WitnessGuard. */
  readonly security?: SecurityVerdict;
}

export type GuardDecision = "allow" | "review" | "block";
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface SecurityFinding {
  /** Stable rule identifier, e.g. "injection.instruction_override" */
  readonly rule: string;
  readonly severity: Severity;
  readonly description: string;
  /** OWASP Top 10 for LLM Applications (2025) category, e.g. "LLM01" */
  readonly owasp?: string;
  /** MITRE ATLAS technique, e.g. "AML.T0051.001" */
  readonly atlas?: string;
  /** Short excerpt of the matched text, when evidence capture is enabled */
  readonly excerpt?: string;
}

export interface SecurityVerdict {
  readonly agentId: string;
  readonly sessionId: string;
  readonly decision: GuardDecision;
  /** 0-100 */
  readonly riskScore: number;
  readonly findings: readonly SecurityFinding[];
  /** Session trust state when the verdict was made */
  readonly sessionTrust: "trusted" | "untrusted" | "hostile";
  /** Capabilities the guarded action would exercise */
  readonly capabilities?: readonly string[];
  /** Set in watch-only mode: the action was allowed, but enforcement would have done this. */
  readonly watchOnly?: { readonly wouldHave: "review" | "block" };
  /**
   * Personal data this action touched. Fingerprints only: they let an auditor
   * find every action involving one person without the data being stored.
   */
  readonly personalData?: {
    readonly kinds: readonly string[];
    /** Fingerprints of the personal values seen, and of the person named. */
    readonly fingerprints: readonly string[];
    /** True when the tool or place is declared as holding personal data. */
    readonly store: boolean;
    /** Fingerprint of the person the call names, when the tool says whose data it is. */
    readonly person?: string;
    /** Fingerprint of the person a message is addressed to. */
    readonly recipient?: string;
    /** Fingerprints of everyone it is addressed to, when there is more than one. */
    readonly recipients?: readonly string[];
  };
}

export interface Seal {
  /** Sequence number from 0. Makes gaps immediately detectable. */
  readonly seq: number;
  /** Hash of the previous entry, or GENESIS for the initial block. */
  readonly prevHash: string;
  /** Hash over this entry's canonical content and `prevHash`. */
  readonly hash: string;
  /** Optional Merkle batch identifier for RFC 3161 timestamping */
  readonly merkleBatchId?: string;
}

export type SealedEntry = AuditEntry & { readonly seal: Seal };

export interface AuditQuery {
  readonly from?: string;
  readonly to?: string;
  readonly subjectId?: string;
  readonly tenantId?: string;
  readonly systemId?: string;
  readonly operation?: string;
  readonly cursor?: string;
  readonly limit?: number;
}

export interface AuditPage {
  readonly entries: readonly SealedEntry[];
  readonly nextCursor?: string;
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. AI AUDIT READINESS & GRC MODELS (ISO 42001 / ISO 23894 / NIST AI RMF / EU AI ACT)
// ─────────────────────────────────────────────────────────────────────────────

export type AI_System_Role = "provider" | "deployer";

export type LifecycleState = "concept" | "development" | "validation" | "production" | "decommissioned";

export type Assurance_Framework = 
  | "ISO/IEC 42001:2023"
  | "ISO/IEC 23894:2023"
  | "NIST AI RMF"
  | "EU AI Act"
  | string;

export interface SystemChangeRecord {
  readonly version: number;
  readonly author: string;
  readonly timestamp: string;
  readonly rationale: string;
}

export interface AI_System_Inventory_Record {
  readonly id: string;
  readonly name: string;
  /** Accountable owner. If null, automatically registers an Evidence_Gap */
  readonly owner: string | null;
  readonly intendedPurpose: string;
  readonly deploymentContext: string;
  readonly lifecycleState: LifecycleState;
  readonly role: AI_System_Role;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly frameworks: readonly Assurance_Framework[];
  readonly version: number;
  readonly changeHistory: readonly SystemChangeRecord[];
  /** Legal review owner required when EU AI Act is selected */
  readonly legalReviewOwner?: string;
}

export interface Control_Claim {
  readonly id: string;
  readonly systemId: string;
  readonly framework: Assurance_Framework;
  readonly objectiveId: string;
  readonly claimText: string;
  readonly owner: string | null;
  readonly linkedEvidenceIds: readonly string[];
}

export type EvidenceCategory = 
  | "event_extract"
  | "document"
  | "approval"
  | "evaluation_result"
  | "cryptographic_proof";

export type EvidenceRepresentation = 
  | "metadata_only"
  | "redacted_content"
  | "full_content";

export interface Evidence_Item {
  readonly id: string;
  readonly claimId?: string;
  readonly systemId: string;
  readonly category: EvidenceCategory;
  readonly representation: EvidenceRepresentation;
  readonly representationRationale?: string;
  readonly hash: string;
  readonly uri?: string;
  readonly createdAt: string;
  readonly expiresAt?: string;
  readonly owner: string | null;
  readonly integrityVerified: boolean;
}

export type GapType = 
  | "missing_evidence"
  | "expired"
  | "integrity_failed"
  | "unassigned_owner"
  | "unmet_criteria";

export interface Evidence_Gap {
  readonly id: string;
  readonly systemId: string;
  readonly claimId?: string;
  readonly gapType: GapType;
  readonly description: string;
  readonly detectedAt: string;
  readonly status: "open" | "closed";
  readonly closure?: {
    readonly closedAt: string;
    readonly closedBy: string;
    readonly rationale: string;
    readonly replacementEvidenceId?: string;
  };
}

export interface Risk_Register_Entry {
  readonly id: string;
  readonly systemId: string;
  readonly riskDescription: string;
  readonly affectedParties: readonly string[];
  readonly assessmentDate: string;
  readonly owner: string;
  readonly treatmentDecision: "mitigate" | "accept" | "transfer" | "avoid";
  readonly reviewDate: string;
  readonly linkedEvidenceIds: readonly string[];
}

export interface Assessment {
  readonly id: string;
  readonly systemId: string;
  readonly scope: string;
  readonly frameworks: readonly Assurance_Framework[];
  readonly assessorId: string;
  readonly startedAt: string;
  readonly completedAt?: string;
  readonly status: "in_progress" | "completed" | "archived";
  readonly reviewCriteria: string;
  readonly baselineEffortHours?: number;
  readonly completedEffortHours?: number;
}

/**
 * Notice: Readiness_Status is a user-configured readiness measurement.
 * It is NOT certification, legal advice, regulatory-applicability analysis,
 * or a guarantee of external audit outcome.
 */
export interface Readiness_Status {
  readonly systemId: string;
  readonly completenessRatio: number;
  readonly totalClaims: number;
  readonly completeClaims: number;
  readonly openGaps: number;
  readonly failedIntegrityCount: number;
  readonly calculatedAt: string;
  readonly disclaimer: string;
}

export interface Evidence_Package_Manifest {
  readonly id: string;
  readonly systemId: string;
  readonly scopeFilters: {
    readonly fromDate?: string;
    readonly toDate?: string;
    readonly eventTypes?: readonly string[];
    readonly systemVersion?: string;
  };
  readonly exportedAt: string;
  readonly exporter: string;
  readonly frameworkMappings: readonly {
    readonly framework: Assurance_Framework;
    readonly objectiveId: string;
    readonly claimId: string;
  }[];
  readonly integrityVerificationResult: {
    readonly verified: boolean;
    readonly chainLength: number;
    readonly verifiedAt: string;
    readonly details?: string;
  };
  readonly omittedContentCategories?: readonly string[];
  readonly items: readonly Evidence_Item[];
  readonly manifestHash: string;
}
