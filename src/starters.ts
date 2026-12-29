/**
 * Starter policies by kind of organisation. A starting point, never a finished policy: every one begins in WATCH
 * mode (records everything, blocks nothing), names no agents, plants no decoys, and says what it assumes.
 * They are not a compliance mapping or a certification, and nothing here replaces your own review.
 */
import type { ToolPolicy } from "./guard.ts";
import type { WitnessPolicyFile } from "./server.ts";

export interface Starter {
  readonly id: string;
  readonly label: string;
  /** One plain sentence: who this is for. */
  readonly forWho: string;
  /** What it assumes, and what to change first. */
  readonly notes: readonly string[];
  readonly tools: Readonly<Record<string, ToolPolicy>>;
}

const read: ToolPolicy = { capabilities: ["read"] };
const trustedRead: ToolPolicy = { capabilities: ["read"], outputTrusted: true };

export const STARTERS: readonly Starter[] = [
  {
    id: "model-only",
    label: "Model calls only",
    forWho: "Apps that only call an AI model (summaries, drafting, classification) and have no tools the AI can use.",
    notes: [
      "No tools are listed, so there are no tool rules to enforce: the value is the sealed record of every model call, who made it (the feature name), and the limits you set.",
      "Have each feature send its name in the x-system-id header. Witness shows and counts calls by that name.",
      "Add per-feature limits with modelLimits when you know what normal looks like.",
    ],
    tools: {},
  },
  {
    id: "customer-support",
    label: "Customer support",
    forWho: "Support assistants that look up customers, answer from a knowledge base, update tickets and may send replies or refunds.",
    notes: ["Refunds and outside email are marked as sensitive: in enforce mode they need a person's approval when the context is untrusted.", "Replace the tool names with your own."],
    tools: {
      search_knowledge_base: trustedRead,
      lookup_customer: { capabilities: ["read"], personalData: true, subjectArg: "customer_id", outputTrusted: true },
      update_ticket: { capabilities: ["write"] },
      send_email: { capabilities: ["external_send"], destinationArg: "to", outputTrusted: true },
      issue_refund: { capabilities: ["payment"], personalData: true, subjectArg: "customer_id" },
    },
  },
  {
    id: "content-moderation",
    label: "Content moderation",
    forWho: "Assistants that screen user posts, messages or comments and may flag, hide or escalate them.",
    notes: ["Reading user content is untrusted input, so it is scanned for instructions hidden in it.", "Hiding or removing content is a change: start in watch mode and review what the assistant would have done."],
    tools: {
      classify_content: read,
      flag_content: { capabilities: ["write"] },
      hide_content: { capabilities: ["write"] },
      escalate_to_human: { capabilities: ["external_send"], destinationArg: "to" },
    },
  },
  {
    id: "finance",
    label: "Finance and banking",
    forWho: "Assistants that read accounts and policy documents, draft messages and may start payments or change records.",
    notes: ["Payments and outside sends are sensitive. Add two-person approval (twoPersonApproval) for payments before enforcing.", "Account lookups hold personal data: give each agent a stated purpose (personalData) before enforcing."],
    tools: {
      search_policy_documents: trustedRead,
      lookup_account: { capabilities: ["read"], personalData: true, subjectArg: "account_id" },
      update_record: { capabilities: ["write"], personalData: true, subjectArg: "account_id" },
      send_email: { capabilities: ["external_send"], destinationArg: "to" },
      initiate_payment: { capabilities: ["payment"], personalData: true, subjectArg: "account_id" },
    },
  },
  {
    id: "healthcare",
    label: "Healthcare",
    forWho: "Assistants that read guidance and patient records, draft notes and may message patients or staff.",
    notes: ["Patient records hold personal data: give each agent a stated purpose and a limit on records per session before enforcing.", "This is a starting point for recording and limiting what an AI does. It is not clinical or legal advice, and not a compliance mapping."],
    tools: {
      search_clinical_guidelines: trustedRead,
      read_patient_record: { capabilities: ["read"], personalData: true, subjectArg: "patient_id" },
      draft_note: { capabilities: ["write"], personalData: true, subjectArg: "patient_id" },
      send_message: { capabilities: ["external_send"], destinationArg: "to", personalData: true, subjectArg: "patient_id" },
    },
  },
  {
    id: "education",
    label: "Education",
    forWho: "Assistants that find course materials, read student records, give feedback and may message students or parents.",
    notes: ["Student records hold personal data: give each agent a stated purpose before enforcing.", "Messages to students or parents are outside sends: list the allowed addresses or domains in allowedDestinations."],
    tools: {
      search_course_materials: trustedRead,
      read_student_record: { capabilities: ["read"], personalData: true, subjectArg: "student_id" },
      write_feedback: { capabilities: ["write"], personalData: true, subjectArg: "student_id" },
      send_message: { capabilities: ["external_send"], destinationArg: "to" },
    },
  },
  {
    id: "community",
    label: "Faith, charity and community organisations",
    forWho: "Assistants that handle member, donor or prayer-request content: summarising, drafting and moderating.",
    notes: ["Requests and member lists are sensitive personal data. Mark the tools that touch them with personalData, and give each agent a stated purpose before enforcing.", "Drafts that go to a person for review are safer than sends: keep outside sends rare and listed."],
    tools: {
      search_knowledge_base: trustedRead,
      read_member_record: { capabilities: ["read"], personalData: true, subjectArg: "member_id" },
      moderate_post: { capabilities: ["write"] },
      draft_message: { capabilities: ["write"] },
      send_message: { capabilities: ["external_send"], destinationArg: "to", personalData: true, subjectArg: "member_id" },
    },
  },
];

export function findStarter(id: string): Starter | undefined { return STARTERS.find((s) => s.id === id); }

/** A complete policy: watch mode, no agents, no decoys. `tenantId` cannot change once evidence exists, so choose it with care. */
export function starterPolicy(id: string, tenantId: string, systemId?: string): WitnessPolicyFile {
  const s = findStarter(id);
  if (!s) throw new Error(`There is no starter called "${id}". Choose one of: ${STARTERS.map((x) => x.id).join(", ")}`);
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(tenantId)) throw new Error(`The organisation name "${tenantId}" must be lowercase letters, digits and dashes (for example acme-bank).`);
  return {
    tenantId,
    ...(systemId ? { systemId } : {}),
    mode: "watch",
    protection: "strong",
    untrustedSensitiveAction: "review",
    tools: s.tools as never,
    agents: {},
    decoys: [],
  } as WitnessPolicyFile;
}
