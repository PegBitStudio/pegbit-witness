/**
 * PegBit Witness — AI Audit Readiness Service
 * 
 * Implements the capabilities specified in .kiro/specs/witness-ai-audit-readiness/requirements.md:
 * - AI System Inventory & Change Versioning (Req 2)
 * - Framework Assurance Objective Mappings for ISO 42001, ISO 23894, NIST AI RMF, EU AI Act (Req 3)
 * - Automatic Evidence Gap Detection (Req 2, 3, 7)
 * - Objective Readiness Measurement without conformity claims (Req 1, 7)
 * - Bounded Privacy-Preserving Evidence Package Export (Req 6, 8)
 */

import { canonical, sha256 } from "./audit.ts";
import type {
  AI_System_Inventory_Record,
  Assurance_Framework,
  Control_Claim,
  Evidence_Gap,
  Evidence_Item,
  Evidence_Package_Manifest,
  Readiness_Status,
} from "./contract.ts";

export const READINESS_DISCLAIMER = 
  "DISCLAIMER: Readiness_Status is a customer-configured operational readiness measurement. " +
  "It does not constitute legal advice, regulatory applicability determination, formal conformity assessment, " +
  "or a guarantee of a successful external audit outcome.";

export interface CreateSystemOptions {
  readonly id: string;
  readonly name: string;
  readonly owner: string | null;
  readonly intendedPurpose: string;
  readonly deploymentContext: string;
  readonly lifecycleState: "concept" | "development" | "validation" | "production" | "decommissioned";
  readonly role: "provider" | "deployer";
  readonly frameworks: readonly Assurance_Framework[];
  readonly legalReviewOwner?: string;
}

export class AIAuditReadinessService {
  private systems: Map<string, AI_System_Inventory_Record> = new Map();
  private claims: Map<string, Control_Claim> = new Map();
  private evidenceItems: Map<string, Evidence_Item> = new Map();
  private gaps: Map<string, Evidence_Gap> = new Map();

  // ───────────────────────────────────────────────────────────────────────────
  // 1. AI SYSTEM INVENTORY (Req 2)
  // ───────────────────────────────────────────────────────────────────────────

  public registerSystem(options: CreateSystemOptions): AI_System_Inventory_Record {
    // Req 1.4: Require legal review owner if EU AI Act is selected
    if (options.frameworks.includes("EU AI Act") && !options.legalReviewOwner) {
      throw new Error(
        "A designated legal-review owner is mandatory before EU AI Act readiness mappings can be activated."
      );
    }

    const now = new Date().toISOString();
    const system: AI_System_Inventory_Record = {
      id: options.id,
      name: options.name,
      owner: options.owner,
      intendedPurpose: options.intendedPurpose,
      deploymentContext: options.deploymentContext,
      lifecycleState: options.lifecycleState,
      role: options.role,
      createdAt: now,
      updatedAt: now,
      frameworks: options.frameworks,
      version: 1,
      changeHistory: [
        {
          version: 1,
          author: options.owner ?? "system_admin",
          timestamp: now,
          rationale: "Initial AI System Inventory Record creation.",
        },
      ],
      legalReviewOwner: options.legalReviewOwner,
    };

    this.systems.set(system.id, system);

    // Req 2.3: Unassigned owner condition automatically registers an Evidence_Gap
    if (!system.owner) {
      this.recordGap({
        id: `gap_owner_${system.id}`,
        systemId: system.id,
        gapType: "unassigned_owner",
        description: `AI System '${system.name}' lacks an accountable governance owner.`,
      });
    }

    return system;
  }

  public updateSystem(
    systemId: string,
    updates: Partial<Omit<CreateSystemOptions, "id">>,
    author: string,
    rationale: string
  ): AI_System_Inventory_Record {
    const existing = this.systems.get(systemId);
    if (!existing) throw new Error(`AI System with ID '${systemId}' not found.`);

    const now = new Date().toISOString();
    const newVersion = existing.version + 1;

    const updated: AI_System_Inventory_Record = {
      ...existing,
      ...updates,
      version: newVersion,
      updatedAt: now,
      changeHistory: [
        ...existing.changeHistory,
        {
          version: newVersion,
          author,
          timestamp: now,
          rationale,
        },
      ],
    };

    // If owner updated from null to valid string, close any unassigned_owner gap
    if (existing.owner === null && updated.owner) {
      const gapId = `gap_owner_${systemId}`;
      if (this.gaps.has(gapId)) {
        this.closeGap(gapId, author, "Accountable owner assigned.");
      }
    }

    this.systems.set(systemId, updated);
    return updated;
  }

  public getSystem(systemId: string): AI_System_Inventory_Record | undefined {
    return this.systems.get(systemId);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // 2. CONTROL CLAIMS & EVIDENCE MAPPINGS (Req 3)
  // ───────────────────────────────────────────────────────────────────────────

  public addControlClaim(claim: Control_Claim): void {
    this.claims.set(claim.id, claim);

    // Req 3.5: If a Control_Claim has no linked Evidence_Item, record an Evidence_Gap
    if (!claim.linkedEvidenceIds || claim.linkedEvidenceIds.length === 0) {
      this.recordGap({
        id: `gap_claim_${claim.id}`,
        systemId: claim.systemId,
        claimId: claim.id,
        gapType: "missing_evidence",
        description: `Control Claim '${claim.objectiveId}' has no supporting evidence items.`,
      });
    }
  }

  public attachEvidenceToClaim(claimId: string, evidenceItem: Evidence_Item): void {
    const claim = this.claims.get(claimId);
    if (!claim) throw new Error(`Claim '${claimId}' not found.`);

    this.evidenceItems.set(evidenceItem.id, evidenceItem);

    const updatedClaim: Control_Claim = {
      ...claim,
      linkedEvidenceIds: Array.from(new Set([...claim.linkedEvidenceIds, evidenceItem.id])),
    };
    this.claims.set(claimId, updatedClaim);

    // Close any open missing_evidence gap for this claim
    const gapId = `gap_claim_${claimId}`;
    if (this.gaps.has(gapId)) {
      this.closeGap(gapId, evidenceItem.owner ?? "system", "Supporting evidence item attached.");
    }
  }

  // ───────────────────────────────────────────────────────────────────────────
  // 3. EVIDENCE GAP MANAGEMENT (Req 3, 7)
  // ───────────────────────────────────────────────────────────────────────────

  public recordGap(gapInput: {
    readonly id: string;
    readonly systemId: string;
    readonly claimId?: string;
    readonly gapType: Evidence_Gap["gapType"];
    readonly description: string;
  }): Evidence_Gap {
    const gap: Evidence_Gap = {
      ...gapInput,
      detectedAt: new Date().toISOString(),
      status: "open",
    };
    this.gaps.set(gap.id, gap);
    return gap;
  }

  public closeGap(gapId: string, closedBy: string, rationale: string, replacementEvidenceId?: string): void {
    const gap = this.gaps.get(gapId);
    if (!gap) return;

    this.gaps.set(gapId, {
      ...gap,
      status: "closed",
      closure: {
        closedAt: new Date().toISOString(),
        closedBy,
        rationale,
        replacementEvidenceId,
      },
    });
  }

  public getGaps(systemId: string): readonly Evidence_Gap[] {
    return Array.from(this.gaps.values()).filter((g) => g.systemId === systemId);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // 4. READINESS STATUS CALCULATION (Req 7)
  // ───────────────────────────────────────────────────────────────────────────

  public calculateReadiness(systemId: string): Readiness_Status {
    const systemClaims = Array.from(this.claims.values()).filter((c) => c.systemId === systemId);
    const systemGaps = Array.from(this.gaps.values()).filter(
      (g) => g.systemId === systemId && g.status === "open"
    );

    let completeCount = 0;
    let failedIntegrityCount = 0;

    for (const claim of systemClaims) {
      // Must have owner
      if (!claim.owner) continue;

      // Must have evidence
      if (!claim.linkedEvidenceIds || claim.linkedEvidenceIds.length === 0) continue;

      // All linked evidence must be verified
      let allValid = true;
      for (const evId of claim.linkedEvidenceIds) {
        const item = this.evidenceItems.get(evId);
        if (!item || !item.integrityVerified) {
          allValid = false;
          if (item && !item.integrityVerified) failedIntegrityCount++;
          break;
        }
      }

      // Must have no open gaps for this claim
      const hasOpenClaimGaps = systemGaps.some((g) => g.claimId === claim.id);

      if (allValid && !hasOpenClaimGaps) {
        completeCount++;
      }
    }

    const completenessRatio = systemClaims.length > 0 ? completeCount / systemClaims.length : 0;

    return {
      systemId,
      completenessRatio: Math.round(completenessRatio * 100) / 100,
      totalClaims: systemClaims.length,
      completeClaims: completeCount,
      openGaps: systemGaps.length,
      failedIntegrityCount,
      calculatedAt: new Date().toISOString(),
      disclaimer: READINESS_DISCLAIMER,
    };
  }

  // ───────────────────────────────────────────────────────────────────────────
  // 5. EVIDENCE PACKAGE EXPORT (Req 6, 8)
  // ───────────────────────────────────────────────────────────────────────────

  public async exportEvidencePackage(
    packageId: string,
    systemId: string,
    exporter: string,
    scopeFilters: Evidence_Package_Manifest["scopeFilters"],
    chainIntegrityResult: { verified: boolean; chainLength: number; details?: string }
  ): Promise<Evidence_Package_Manifest> {
    const system = this.systems.get(systemId);
    if (!system) throw new Error(`System '${systemId}' not found.`);

    const relevantClaims = Array.from(this.claims.values()).filter((c) => c.systemId === systemId);
    const relevantEvidenceIds = new Set(relevantClaims.flatMap((c) => c.linkedEvidenceIds));
    const items = Array.from(this.evidenceItems.values()).filter((item) =>
      relevantEvidenceIds.has(item.id)
    );

    const frameworkMappings = relevantClaims.map((c) => ({
      framework: c.framework,
      objectiveId: c.objectiveId,
      claimId: c.id,
    }));

    const manifestBody = {
      id: packageId,
      systemId,
      scopeFilters,
      exportedAt: new Date().toISOString(),
      exporter,
      frameworkMappings,
      integrityVerificationResult: {
        verified: chainIntegrityResult.verified,
        chainLength: chainIntegrityResult.chainLength,
        verifiedAt: new Date().toISOString(),
        details: chainIntegrityResult.details,
      },
      items,
    };

    const manifestHash = await sha256(canonical(manifestBody));

    return {
      ...manifestBody,
      manifestHash,
    };
  }
}
