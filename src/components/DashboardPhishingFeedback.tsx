import { useState } from "react";
import { API_BASE } from "../api";

type Props = {
  emailId: string;
  subject: string;
};

export default function DashboardPhishingFeedback({ emailId, subject }: Props) {
  const [open, setOpen] = useState(false);
  const [feedbackType, setFeedbackType] = useState<"Helpful" | "Not Helpful">("Helpful");
  const [comment, setComment] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  async function submitFeedback() {
    if (submitting) return;

    setSubmitting(true);
    setMessage("");
    setError("");

    try {
      const response = await fetch(`${API_BASE}/api/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({
          email_id: emailId,
          classification: "Phishing",
          feedback_type: feedbackType,
          comment: comment.trim(),
        }),
      });

      const result = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(result.error || result.message || "Feedback submission failed.");
      }

      setMessage("Feedback submitted successfully!");
      setComment("");
      window.setTimeout(() => {
        setOpen(false);
        window.dispatchEvent(new CustomEvent("phishsense-open-inbox"));
      }, 900);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not submit feedback.");
    } finally {
      setSubmitting(false);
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
          setMessage("");
          setError("");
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
            <h3 style={{ color: "#ffffff", WebkitTextFillColor: "#ffffff" }}>Phishing feedback</h3>
            <p style={{ color: "#ffffff", WebkitTextFillColor: "#ffffff" }}>{subject}</p>

            <label style={{ display: "block", marginBottom: "12px", color: "#ffffff", WebkitTextFillColor: "#ffffff" }}>
              <input
                type="radio"
                name={`feedback-${emailId}`}
                checked={feedbackType === "Helpful"}
                onChange={() => setFeedbackType("Helpful")}
              />{" "}
              <span style={{ color: "#ffffff", WebkitTextFillColor: "#ffffff", opacity: 1, visibility: "visible", fontWeight: 600 }}>Helpful</span>
            </label>

            <label style={{ display: "block", marginBottom: "16px", color: "#ffffff", WebkitTextFillColor: "#ffffff" }}>
              <input
                type="radio"
                name={`feedback-${emailId}`}
                checked={feedbackType === "Not Helpful"}
                onChange={() => setFeedbackType("Not Helpful")}
              />{" "}
              <span style={{ color: "#ffffff", WebkitTextFillColor: "#ffffff", opacity: 1, visibility: "visible", fontWeight: 600 }}>Not Helpful</span>
            </label>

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

            {message && <p style={{ color: "#15803d" }}>{message}</p>}
            {error && <p style={{ color: "#dc2626" }}>{error}</p>}

            <div style={{ display: "flex", justifyContent: "flex-end", gap: "8px", marginTop: "16px" }}>
              <button
                type="button"
                onClick={() => setOpen(false)}
                style={secondaryButton}
              >
                Close
              </button>
              <button
                type="button"
                disabled={submitting}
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




