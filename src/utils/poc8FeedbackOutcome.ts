export type FeedbackOutcomeStatus =
  | "saved"
  | "corrected"
  | "moved-to-inbox"
  | "retained"
  | "reassessment-failed"
  | "unknown";

export type POC8FeedbackResponse = {
  correction?: {
    status?: string;
    applied?: boolean;
    classification?: string;
    email_id?: string;
    classification_version?: string;
    folder_override?: "INBOX";
  } | null;
};

export function describePOC8FeedbackOutcome(
  feedbackType: "HELPFUL" | "NOT_HELPFUL",
  correctionRequested: boolean,
  response: POC8FeedbackResponse,
): { status: FeedbackOutcomeStatus; message: string } {
  if (!correctionRequested) {
    return feedbackType === "HELPFUL"
      ? { status: "saved", message: "Helpful feedback saved. The existing classification was not changed." }
      : { status: "saved", message: "Not Helpful feedback saved. No reclassification was requested; the existing classification was not changed." };
  }

  const correction = response.correction;
  if (correction?.status === "MOVED_TO_INBOX_BY_USER" && correction.folder_override === "INBOX" && correction.applied === true) {
    return { status: "moved-to-inbox", message: "Moved to Inbox by user" };
  }
  const classification = String(correction?.classification || "").toUpperCase();
  const label: Record<string, string> = {
    SAFE: "Safe",
    SPAM: "Spam",
    PHISHING: "Phishing",
    REVIEW: "Review",
    PENDING: "Pending",
  };

  if ((correction?.status === "CORRECTED_SAFE" || correction?.applied === true)
      && classification === "SAFE") {
    return {
      status: "corrected",
      message: "Feedback saved. Reassessment returned Safe, and the classification was corrected.",
    };
  }

  const unavailable = correction?.status === "REASSESSMENT_FAILED"
    || (!correction?.status && /reassessment (?:was )?unavailable|reassessment failed/i.test(String((correction as { message?: string } | null | undefined)?.message || "")));
  if (unavailable) {
    return {
      status: "reassessment-failed",
      message: "Feedback was saved, but reassessment failed. The existing security classification was retained.",
    };
  }

  if (correction?.status === "SECURITY_CLASSIFICATION_RETAINED" || correction?.applied === false) {
    const returned = label[classification] || "Pending";
    return {
      status: "retained",
      message: `Feedback saved. Reassessment returned ${returned}; the existing security classification was retained.`,
    };
  }

  return {
    status: "unknown",
    message: "Feedback was saved, but no usable reassessment result was returned. The existing classification was left unchanged.",
  };
}
