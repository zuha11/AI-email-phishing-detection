import { useState } from "react";
import { API_BASE } from "../api";
import { describePOC8FeedbackOutcome, type FeedbackOutcomeStatus, type POC8FeedbackResponse } from "../utils/poc8FeedbackOutcome";

type Props = {
  userId: string;
  emailId: string;
  subject: string;
  onCorrectionApplied?: (emailId: string, classificationVersion: string, responseUserId: string) => void;
  onInboxOverrideApplied?: (emailId: string, responseUserId: string) => void;
};

export default function DashboardPhishingFeedback({ userId, emailId, subject, onCorrectionApplied, onInboxOverrideApplied }: Props) {
  const [open, setOpen] = useState(false);
  const [feedbackType, setFeedbackType] = useState<"HELPFUL" | "NOT_HELPFUL">("HELPFUL");
  const [reportIncorrect, setReportIncorrect] = useState(false);
  const [moveToInbox, setMoveToInbox] = useState(false);
  const [comment, setComment] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [outcomeStatus, setOutcomeStatus] = useState<FeedbackOutcomeStatus | null>(null);
  const [pendingCorrection, setPendingCorrection] = useState<{ emailId: string; version: string; userId: string } | null>(null);

  async function submitFeedback() {
    if (submitting) return;
    const submittingUserId = userId;

    setSubmitting(true);
    setMessage("");
    setError("");
    setOutcomeStatus(null);
    setPendingCorrection(null);

    try {
      const response = await fetch(`${API_BASE}/api/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({
          email_id: emailId,
          classification: "Phishing",
          feedback_type: feedbackType,
          report_incorrect: feedbackType === "NOT_HELPFUL" && reportIncorrect,
          move_to_inbox: feedbackType === "NOT_HELPFUL" && reportIncorrect && moveToInbox,
          comment: comment.trim(),
        }),
      });

      const result = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(result.error || result.message || "Feedback submission failed.");
      }

      const correctionRequested = feedbackType === "NOT_HELPFUL" && reportIncorrect;
      const outcome = describePOC8FeedbackOutcome(
        feedbackType,
        correctionRequested,
        result as POC8FeedbackResponse,
      );
      setMessage(outcome.message);
      setOutcomeStatus(outcome.status);
      if (result.correction?.folder_override === "INBOX" && result.correction.applied === true) {
        onInboxOverrideApplied?.(emailId, submittingUserId);
      }
      if (outcome.status === "corrected"
          && result.correction?.applied === true
          && typeof result.correction.email_id === "string"
          && typeof result.correction.classification_version === "string") {
        setPendingCorrection({
          emailId: result.correction.email_id,
          version: result.correction.classification_version,
          userId: submittingUserId,
        });
      }
      setComment("");
    } catch (err) {
      setOutcomeStatus(null);
      setError(err instanceof Error ? err.message : "Could not submit feedback.");
    } finally {
      setSubmitting(false);
    }
  }

  function dismissFeedback() {
    setOpen(false);
    const correction = pendingCorrection;
    setPendingCorrection(null);
    if (correction) {
      onCorrectionApplied?.(correction.emailId, correction.version, correction.userId);
    }
  }

  const primaryButton: React.CSSProperties = {
    padding: "9px 15px",
    borderRadius: "8px",
    border: "none",
    background: "#7046d9",
    color: "#ffffff", WebkitTextFillColor: "#ffffff",
    fontWeight: 600,
    cursor: "pointer",
  };

  const secondaryButton: React.CSSProperties = {
    ...primaryButton,
    background: "#ffffff",
    border: "1px solid #64748b",
    color: "#334155",
    WebkitTextFillColor: "#334155",
  };

  return (
    <>
      <button
        type="button"
        onClick={() => {
          setOpen(true);
          setFeedbackType("HELPFUL");
          setReportIncorrect(false);
          setMoveToInbox(false);
          setMessage("");
          setError("");
          setOutcomeStatus(null);
          setPendingCorrection(null);
        }}
        style={primaryButton}
      >
        Feedback
      </button>

      {open && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 9999,
            background: "rgba(15,23,42,0.65)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "20px",
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Phishing feedback"
            className="feedback-contrast-dialog"
            style={{
              width: "100%",
              maxWidth: "440px",
              backgroundColor: "#ffffff",
              color: "#111827",
              borderRadius: "14px",
              padding: "22px",
              boxShadow: "0 20px 50px rgba(0,0,0,0.25)",
            }}
          >
            <h3 className="feedback-contrast-copy" style={{ color: "#172033", WebkitTextFillColor: "#172033" }}>Phishing feedback</h3>
            <p className="feedback-contrast-copy" style={{ color: "#172033", WebkitTextFillColor: "#172033" }}>{subject}</p>

            <label className="feedback-contrast-choice" style={{ display: "block", marginBottom: "12px", color: "#172033", WebkitTextFillColor: "#172033" }}>
              <input
                type="radio"
                name={`feedback-${emailId}`}
                checked={feedbackType === "HELPFUL"}
                onChange={() => { setFeedbackType("HELPFUL"); setMoveToInbox(false); }}
              />{" "}
              Helpful
            </label>

            <label className="feedback-contrast-choice" style={{ display: "block", marginBottom: "16px", color: "#172033", WebkitTextFillColor: "#172033" }}>
              <input
                type="radio"
                name={`feedback-${emailId}`}
                checked={feedbackType === "NOT_HELPFUL"}
                onChange={() => setFeedbackType("NOT_HELPFUL")}
              />{" "}
              Not Helpful
            </label>

            {feedbackType === "NOT_HELPFUL" && (
              <label className="feedback-contrast-choice" style={{ display: "flex", gap: 8, alignItems: "flex-start", margin: "8px 0 14px", color: "#172033", WebkitTextFillColor: "#172033" }}>
                <input
                  type="checkbox"
                  checked={reportIncorrect}
                  onChange={(event) => { setReportIncorrect(event.target.checked); if (!event.target.checked) setMoveToInbox(false); }}
                  style={{ marginTop: 3 }}
                />
                <span>Report this as an incorrect Phishing classification and recheck this email. Confirm the Inbox move below only if you want to move it despite the AI Phishing classification.</span>
              </label>
            )}

            {feedbackType === "NOT_HELPFUL" && reportIncorrect && (
              <label className="feedback-contrast-choice" style={{ display: "flex", gap: 8, alignItems: "flex-start", margin: "8px 0 14px", color: "#172033", WebkitTextFillColor: "#172033" }}>
                <input type="checkbox" checked={moveToInbox} onChange={(event) => setMoveToInbox(event.target.checked)} style={{ marginTop: 3 }} />
                <span>Confirm: move this email to Inbox despite its AI Phishing classification. The Phishing warning remains.</span>
              </label>
            )}

            <textarea
              value={comment}
              onChange={(event) => setComment(event.target.value)}
              placeholder="Optional comment"
              rows={3}
              style={{
                width: "100%",
                boxSizing: "border-box",
                padding: "10px",
                border: "1px solid #64748b",
                borderRadius: "8px",
                color: "#111827",
                backgroundColor: "#ffffff",
              }}
            />

            {message && <p role="status" aria-live="polite" style={{ color: outcomeStatus === "retained" || outcomeStatus === "unknown" || outcomeStatus === "reassessment-failed" ? "#a16207" : "#15803d" }}>{message}</p>}
            {error && <p style={{ color: "#dc2626" }}>{error}</p>}

            <div style={{ display: "flex", justifyContent: "flex-end", gap: "8px", marginTop: "16px" }}>
              <button
                type="button"
                onClick={dismissFeedback}
                style={secondaryButton}
              >
                Close
              </button>
              <button
                type="button"
                disabled={submitting || !!message}
                onClick={submitFeedback}
                style={{ ...primaryButton, opacity: submitting ? 0.65 : 1 }}
              >
                {submitting ? "Submitting..." : "Submit feedback"}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}




