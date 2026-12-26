export type SanitizedSecurityEvidence = {
  poc2RuleApplied: boolean;
  senderWarning: boolean;
  authenticationWarning: boolean;
  destinationMismatch: boolean;
  credentialOrOtpConcern: boolean;
  coerciveContext: boolean;
};

export type PhishingExplanation = {
  routingReasonCode: string | null;
  routingExplanation: string;
  poc3RuleIds: string[];
  securityEvidence: SanitizedSecurityEvidence;
};

export type PhishingExplanationRecoveryStatus =
  | { kind: "classification_changed"; latestClassification: "Safe" | "Spam" | "Review" | "Pending" }
  | { kind: "unavailable" };

export function sanitizePhishingExplanationRecoveryStatus(value: unknown): PhishingExplanationRecoveryStatus | undefined {
  const record = asRecord(value);
  if (record?.kind === "unavailable") return { kind: "unavailable" };
  if (record?.kind === "classification_changed"
      && ["Safe", "Spam", "Review", "Pending"].includes(String(record.latestClassification))) {
    return {
      kind: "classification_changed",
      latestClassification: record.latestClassification as "Safe" | "Spam" | "Review" | "Pending",
    };
  }
  return undefined;
}

const ROUTE_EXPLANATIONS: Record<string, string> = {
  ROUTE_CONFIRMED_PHISHING: "The combined security checks found corroborating evidence of a phishing attempt.",
  ROUTE_CONFIRMED_FINANCIAL_DECEPTION: "A recipient-directed financial action was combined with evidence of deceptive identity or beneficiary claims.",
  ROUTE_SUSPECTED_PRIZE_PHISHING: "An unexpected prize claim, identity check, action link, and inconsistent sender or organizer evidence combined into a high-risk pattern.",
  ROUTE_OTP_ADDITIONAL_SENSITIVE_INFORMATION: "A verification workflow also requested additional sensitive information.",
  ROUTE_PRIZE_IDENTITY_REVIEW: "A prize-related identity or sensitive-information request needs review because confirmation evidence is incomplete.",
  ROUTE_POC2_PROMOTIONAL_UNCERTAINTY: "Promotional consent or sender authorization remained unresolved.",
  ROUTE_CORROBORATED_WEAK_POC3_SECURITY_EVIDENCE: "Independent sender, authentication, or action-link evidence raised a security concern.",
  ROUTE_POC3_CONTEXTUAL_SENSITIVE_REQUEST_REVIEW: "A phishing prediction coincided with a contextually connected request for sensitive information.",
  ROUTE_POC3_COERCIVE_ACCOUNT_ACTION_REVIEW: "A recipient-directed action was connected to an account restriction or loss consequence.",
  ROUTE_POC3_UNRESOLVED_FINANCIAL_ACTION_REVIEW: "A phishing prediction coincided with an unresolved financial action.",
  CLASSIFY_CONFIRMED_POC2_DECEPTIVE_SPAM: "POC2 applied its confirmed deceptive-spam rule.",
  CLASSIFY_CONTEXTUAL_UNSOLICITED_BULK_SPAM: "Unwanted commercial solicitation was corroborated by bulk-distribution and POC2 evidence.",
  CLASSIFY_PRIMARY_ORDINARY_OTP: "The message matched an ordinary verification workflow without an additional sensitive-information request.",
  CLASSIFY_PRIMARY_FINANCIAL_CONTEXT: "Financial context was supported and no higher-priority confirmed threat applied.",
  CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE: "The message had a supported contextual purpose and no higher-priority confirmed threat applied.",
  CLASSIFY_PRIMARY_LEGITIMATE_PROMOTION: "The promotional purpose was supported by campaign or subscription context.",
  CLASSIFY_PRIMARY_CORROBORATED_CAMPAIGN: "Campaign context was supported by independent evidence.",
  CLASSIFY_PRIMARY_LEGITIMATE_SERVICE: "A service or account event was supported by contextual details.",
  CLASSIFY_PRIMARY_DEFAULT: "The combined analyzer did not establish a higher-priority phishing condition.",
};

const POC3_RULE_LABELS: Record<string, string> = {
  POC3_R1: "Sender authentication and link-domain alignment were observed (supporting context, not proof of safety).",
  POC3_R2: "A recipient-directed action link used a domain that differed from the sender organization.",
  POC3_R3: "An institutional action request came from an unverified public-webmail sender.",
  POC3_R4: "Credential-related and contextual pressure or deception evidence were associated.",
  POC3_R5: "An action-link mismatch was corroborated by conflicting sender-authentication evidence.",
  POC3_CREDENTIAL_REQUEST_ACCOUNT_THREAT: "A credential request was paired with an action destination and account-threat context.",
  POC3_OTP_HARVESTING: "An OTP-disclosure request was corroborated by credential-harvesting or coercive evidence.",
  POC3_PRIZE_PHISHING: "An unexpected prize claim was combined with identity verification and inconsistent organizer evidence.",
  POC3_PRIZE_IDENTITY_REVIEW: "A prize claim involved an identity or sensitive-information request without full confirmation evidence.",
  POC3_FAKE_SECURITY_ALERT: "An account-security threat was corroborated by credential, sender, or destination evidence.",
  POC3_BRAND_IMPERSONATION: "A claimed organization identity conflicted with sender, destination, or authentication evidence during a sensitive action.",
};

const KNOWN_RULE_IDS = new Set(Object.keys(POC3_RULE_LABELS));
const SAFE_CODE_PATTERN = /^(?:ROUTE|CLASSIFY)_[A-Z0-9_]{1,80}$/;

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function sanitizeRuleIds(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const ids = value.flatMap((entry) => {
    const record = asRecord(entry);
    const id = typeof entry === "string"
      ? entry
      : typeof record?.id === "string" ? record.id : "";
    return KNOWN_RULE_IDS.has(id) ? [id] : [];
  });
  return [...new Set(ids)];
}

function sanitizeEvidence(value: unknown): SanitizedSecurityEvidence {
  const record = asRecord(value);
  return {
    poc2RuleApplied: record?.poc2RuleApplied === true,
    senderWarning: record?.senderWarning === true,
    authenticationWarning: record?.authenticationWarning === true,
    destinationMismatch: record?.destinationMismatch === true,
    credentialOrOtpConcern: record?.credentialOrOtpConcern === true,
    coerciveContext: record?.coerciveContext === true,
  };
}

export function sanitizeCachedPhishingExplanation(value: unknown): PhishingExplanation | undefined {
  const record = asRecord(value);
  if (!record) return undefined;

  const rawCode = typeof record.routingReasonCode === "string"
    ? record.routingReasonCode
    : null;
  const routingReasonCode = rawCode && SAFE_CODE_PATTERN.test(rawCode)
    ? rawCode
    : null;
  const poc3RuleIds = sanitizeRuleIds(record.poc3RuleIds);
  const securityEvidence = sanitizeEvidence(record.securityEvidence);

  if (!routingReasonCode && poc3RuleIds.length === 0 && !Object.values(securityEvidence).some(Boolean)) {
    return undefined;
  }

  return {
    routingReasonCode,
    routingExplanation: routingReasonCode
      ? ROUTE_EXPLANATIONS[routingReasonCode] ?? "The combined analyzer returned a security routing reason."
      : "The combined analyzer returned security evidence but no recognized routing reason.",
    poc3RuleIds,
    securityEvidence,
  };
}

export function buildPhishingExplanation(result: unknown): PhishingExplanation {
  const root = asRecord(result) ?? {};
  const routingRaw = typeof root.routing_reason_code === "string"
    ? root.routing_reason_code
    : "";
  const routingReasonCode = SAFE_CODE_PATTERN.test(routingRaw) ? routingRaw : null;
  const poc3RuleIds = sanitizeRuleIds(root.poc3_rules);
  const sender = asRecord(root.sender);
  const authentication = asRecord(root.authentication);
  const poc2 = asRecord(root.poc2_security);
  const authStatuses = [authentication?.spf, authentication?.dkim, authentication?.dmarc, authentication?.alignment]
    .map((item) => typeof item === "string" ? item.toLowerCase() : "");
  const authenticationWarning = authStatuses.some((item) =>
    ["fail", "softfail", "permerror", "temperror", "mismatch"].includes(item)
  );
  const destinationMismatch = poc3RuleIds.includes("POC3_R2") || poc3RuleIds.includes("POC3_R5");
  const credentialOrOtpConcern = [
    "POC3_R4",
    "POC3_CREDENTIAL_REQUEST_ACCOUNT_THREAT",
    "POC3_OTP_HARVESTING",
  ].some((id) => poc3RuleIds.includes(id));

  return {
    routingReasonCode,
    routingExplanation: routingReasonCode
      ? ROUTE_EXPLANATIONS[routingReasonCode] ?? "The combined analyzer returned a security routing reason."
      : "The combined analyzer classified this message as phishing but did not return a recognized routing reason.",
    poc3RuleIds,
    securityEvidence: {
      poc2RuleApplied: poc2?.rule_applied === true,
      senderWarning: Array.isArray(sender?.indicators) && sender.indicators.length > 0,
      authenticationWarning,
      destinationMismatch,
      credentialOrOtpConcern,
      coerciveContext: routingReasonCode === "ROUTE_POC3_COERCIVE_ACCOUNT_ACTION_REVIEW"
        || poc3RuleIds.includes("POC3_FAKE_SECURITY_ALERT"),
    },
  };
}

export function describePoc3Rule(ruleId: string): string {
  return POC3_RULE_LABELS[ruleId] ?? "An additional contextual phishing-security rule matched.";
}

export function updateOneCachedPhishingExplanation(
  records: unknown,
  emailId: string,
  currentVersion: string,
  explanation: PhishingExplanation,
): { records: unknown[]; updated: boolean } {
  if (!Array.isArray(records) || !emailId || !currentVersion) {
    return { records: Array.isArray(records) ? records : [], updated: false };
  }

  let updated = false;
  const next = records.map((item: unknown) => {
    const record = asRecord(item);
    if (!record || String(record.id ?? "") !== emailId) return item;
    if (String(record.classification ?? "").toLowerCase() !== "phishing"
        || record.manualSafeOverride === true
        || String(record.classificationVersion ?? "") !== currentVersion) return item;
    updated = true;
    const nextRecord: Record<string, unknown> = {
      ...record,
      phishingExplanation: sanitizeCachedPhishingExplanation(explanation),
    };
    delete nextRecord.phishingExplanationRecoveryStatus;
    return nextRecord;
  });
  return { records: next, updated };
}

export function updateOneCachedPhishingExplanationStatus(
  records: unknown,
  emailId: string,
  currentVersion: string,
  status: PhishingExplanationRecoveryStatus,
): { records: unknown[]; updated: boolean } {
  if (!Array.isArray(records) || !emailId || !currentVersion) {
    return { records: Array.isArray(records) ? records : [], updated: false };
  }
  let updated = false;
  const next = records.map((item: unknown) => {
    const record = asRecord(item);
    if (!record || String(record.id ?? "") !== emailId
        || String(record.classification ?? "").toLowerCase() !== "phishing"
        || record.manualSafeOverride === true
        || String(record.classificationVersion ?? "") !== currentVersion) return item;
    updated = true;
    return { ...record, phishingExplanationRecoveryStatus: sanitizePhishingExplanationRecoveryStatus(status) };
  });
  return { records: next, updated };
}
