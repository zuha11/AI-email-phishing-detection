import { API_BASE } from "../api";
import { describePOC8FeedbackOutcome, type FeedbackOutcomeStatus, type POC8FeedbackResponse } from "../utils/poc8FeedbackOutcome";
import { sanitizeCachedPhishingExplanation, sanitizePhishingExplanationRecoveryStatus, type PhishingExplanation, type PhishingExplanationRecoveryStatus } from "../utils/phishingExplanation";
import { isActivePhishingEmail, type InboxOverrideValidationStatus } from "../utils/poc8DashboardHydration";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import {
  ShieldAlert,
  AlertTriangle,
  ChevronRight,
  Mail,
  MoreVertical,
  X,
  Ban,
  Activity,
} from "lucide-react";

type SpamPhishingProps = {
  userId?: string;
  emails?: Array<{
    id: string;
    sender: string;
    subject: string;
    preview: string;
    time: string;
    userInboxOverride?: boolean;
    classification?: string;
    classificationVersion?: string;
    manualSafeOverride?: boolean;
    address?: string;
    phishingExplanation?: PhishingExplanation;
    phishingExplanationRecoveryStatus?: PhishingExplanationRecoveryStatus;
  }>;
  emailsLoaded?: boolean;
  overrideValidationStatus: InboxOverrideValidationStatus;
  classificationVersion: string;
  onAddAnotherAccount?: () => void;
  onFeedbackSubmitted?: (result?: {
    correction?: {
      status?: string;
      applied?: boolean;
      email_id?: string;
      classification?: string;
      classification_version?: string;
      folder_override?: "INBOX";
      message?: string;
    } | null;
  }, responseUserId?: string) => void;
};

type FeedbackSubmitResult = NonNullable<SpamPhishingProps["onFeedbackSubmitted"]> extends (result?: infer T) => void ? T : never;

const FLOODING_AUTO_REFRESH_MS = 5 * 60 * 1000;

type Threat = {
  id: string | number;
  emailId?: string;
  sender: string;
  subject: string;
  type: "PHISHING" | "REVIEW" | "SPAM" | "FLOODING";
  riskLevel?: string;
  email: string;
  category: string;
  reason: string;
  riskScore?: number;
  timestamp?: string;
  phishingExplanation?: PhishingExplanation;
  phishingExplanationRecoveryStatus?: PhishingExplanationRecoveryStatus;
};

type POC7Result = {
  id?: string | number;
  sender?: string;
  subject?: string;
  timestamp?: string;
  risk_level?: string;
  score?: number;
  reasons?: string[] | string;
};

export const SMARTMAIL_THREAT_QUEUE_KEY = "smartmail_threat_queue";

// HTTPS matches the Flask server address.




function convertTimestamp(value: string | undefined): string | null {
  if (!value) return null;

  const parsed = new Date(value);

  if (Number.isNaN(parsed.getTime())) return null;

  return parsed.toISOString();
}

function getReasons(value: string[] | string | undefined): string {
  if (Array.isArray(value)) return value.join(" ");
  if (typeof value === "string") return value;

  return "POC7 identified a possible email-flooding pattern. Review the detection result.";
}

function mapPOC7Results(results: POC7Result[]): Threat[] {
  return results.map((result, index) => ({
    id: `POC7-${result.id ?? index}`,
    emailId: result.id == null ? undefined : String(result.id),
    sender: result.sender || "Unknown sender",
    subject: result.subject || "Email flooding alert",
    type: "FLOODING",
    riskLevel: String(result.risk_level || "").trim().toUpperCase(),
    email: result.sender || "Sender unavailable",
    category: "POC7 Email Flooding",
    reason: getReasons(result.reasons),
    riskScore: typeof result.score === "number" ? result.score : undefined,
    timestamp: result.timestamp,
  }));
}
export default function SpamPhishing({ userId, emails = [], emailsLoaded = false, overrideValidationStatus, classificationVersion, onFeedbackSubmitted }: SpamPhishingProps) {
  const [selectedThreat, setSelectedThreat] = useState<Threat | null>(null);
const [selectedRiskLevel, setSelectedRiskLevel] = useState<string | null>(null);
  const [riskPage, setRiskPage] = useState(1);
  const [searchText, setSearchText] = useState("");
  const [filter, setFilter] = useState<
    "ALL" | "PHISHING" | "REVIEW" | "SPAM" | "FLOODING"
  >("ALL");
  const [showMoreOptions, setShowMoreOptions] = useState(false);

  const [feedbackThreat, setFeedbackThreat] = useState<Threat | null>(null);
  const [feedbackType, setFeedbackType] = useState<"HELPFUL" | "NOT_HELPFUL">("HELPFUL");
  const [reportIncorrect, setReportIncorrect] = useState(false);
  const [moveToInbox, setMoveToInbox] = useState(false);
  const [feedbackComment, setFeedbackComment] = useState("");
  const [feedbackSubmitting, setFeedbackSubmitting] = useState(false);
  const [feedbackMessage, setFeedbackMessage] = useState("");
  const [feedbackError, setFeedbackError] = useState("");
  const [feedbackOutcomeStatus, setFeedbackOutcomeStatus] = useState<FeedbackOutcomeStatus | null>(null);

  const submitFeedback = async () => {
    if (!feedbackThreat?.emailId || feedbackSubmitting) return;
    const submittingUserId = userId ?? "";

    setFeedbackSubmitting(true);
    setFeedbackError("");
    setFeedbackMessage("");
    setFeedbackOutcomeStatus(null);

    try {
      const response = await fetch(`${API_BASE}/api/feedback`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email_id: feedbackThreat.emailId,
          classification: feedbackThreat.type,
          feedback_type: feedbackType,
          report_incorrect: feedbackType === "NOT_HELPFUL"
            && reportIncorrect
            && (feedbackThreat.type === "PHISHING" || feedbackThreat.type === "SPAM"),
          move_to_inbox: feedbackType === "NOT_HELPFUL"
            && reportIncorrect
            && moveToInbox
            && feedbackThreat.type === "PHISHING",
          comment: feedbackComment.trim(),
        }),
      });

      const data = await response.json();

      if (!response.ok || data.success === false) {
        throw new Error(data.message || data.error || "Could not submit feedback.");
      }

      const correctionRequested = feedbackType === "NOT_HELPFUL"
        && reportIncorrect
        && (feedbackThreat.type === "PHISHING" || feedbackThreat.type === "SPAM");
      const outcome = describePOC8FeedbackOutcome(
        feedbackType,
        correctionRequested,
        data as POC8FeedbackResponse,
      );
      setFeedbackMessage(outcome.message);
      setFeedbackOutcomeStatus(outcome.status);
      setFeedbackComment("");
      onFeedbackSubmitted?.(data as FeedbackSubmitResult, submittingUserId);
    } catch (error) {
      setFeedbackOutcomeStatus(null);
      setFeedbackError(
        error instanceof Error ? error.message : "Could not submit feedback."
      );
    } finally {
      setFeedbackSubmitting(false);
    }
  };

  const classificationThreats = useMemo((): Threat[] => {
    if (!emailsLoaded) return [];
    return emails.flatMap((email, index) => {
      if (
        email.manualSafeOverride !== true
        && String(email.classificationVersion ?? "") !== classificationVersion
      ) return [];

      const finalClassification = String(email.classification ?? "").toLowerCase();
      if (finalClassification === "phishing" && !isActivePhishingEmail(email)) return [];

      let type: Threat["type"];
      if (finalClassification === "phishing") type = "PHISHING";
      else if (finalClassification === "review") type = "REVIEW";
      else if (finalClassification === "spam") type = "SPAM";
      else return [];

      const sender = email.sender || email.address || "Unknown sender";
      return [{
        id: `classified-${email.id || index}`,
        emailId: email.id,
        sender,
        subject: email.subject || "(No subject)",
        type,
        email: email.address || sender,
        category: type === "REVIEW" ? "Security Review" :
          type === "PHISHING" ? "Combined Phishing" : "Combined Spam",
        reason: type === "REVIEW"
          ? "Combined security routing requires review."
          : type === "PHISHING"
            ? "Classified as phishing by combined security routing."
            : "Classified as spam by combined security routing.",
        timestamp: convertTimestamp(email.time) ?? undefined,
        phishingExplanation: type === "PHISHING"
          ? sanitizeCachedPhishingExplanation(email.phishingExplanation)
          : undefined,
        phishingExplanationRecoveryStatus: type === "PHISHING"
          ? sanitizePhishingExplanationRecoveryStatus(email.phishingExplanationRecoveryStatus)
          : undefined,
      }];
    });
  }, [emails, emailsLoaded, classificationVersion]);

  const poc7CacheKey = `smartmail_poc7_results_user_${userId}`;
  const [poc7FloodingThreats, setPoc7FloodingThreats] = useState<Threat[]>(() => {
    try {
      const saved = localStorage.getItem(poc7CacheKey);
      const parsed = saved ? JSON.parse(saved) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  });
  const poc7ScanInProgressRef = useRef(false);
  const historySyncSignatureRef = useRef("");

  // Restore and persist account-scoped SPAM/PHISHING history.
  useEffect(() => {
    if (!userId) {
      historySyncSignatureRef.current = "";
      return;
    }

    const eligible = classificationThreats.filter(
      (threat) =>
        (threat.type === "SPAM" || threat.type === "PHISHING") &&
        Boolean(threat.emailId)
    );

    const signature =
      `${userId}|` +
      eligible.map((threat) => threat.emailId).sort().join("|");

    if (historySyncSignatureRef.current === signature) return;
    historySyncSignatureRef.current = signature;

    let cancelled = false;

    const syncThreatHistory = async () => {
      try {
        const response = await fetch(`${API_BASE}/api/threat-history`, {
          method: "GET",
          credentials: "include",
        });

        if (!response.ok) {
          throw new Error(`Threat history request failed (${response.status}).`);
        }

        const data = await response.json();
        if (cancelled || data.success !== true) return;

        const scannedIds: string[] = Array.isArray(data.scanned_ids)
          ? data.scanned_ids.map((id: unknown) => String(id))
          : [];

        // Persisted threat history is archival. Current threat placement comes
        // only from this user's versioned cache of combined final classifications.


        const scanned = new Set(scannedIds);

        for (const threat of eligible) {
          if (cancelled || scanned.has(threat.emailId!)) continue;

          const saveResponse = await fetch(`${API_BASE}/api/threat-history`, {
            method: "POST",
            credentials: "include",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              email_id: threat.emailId,
              threat: {
                id: threat.id,
                sender: threat.sender,
                subject: threat.subject,
                type: threat.type,
                email: threat.email,
                category: threat.category,
                reason: threat.reason,
                body: "",
                time: threat.timestamp || new Date().toISOString(),
                spamPrediction: threat.type === "SPAM",
                phishingPrediction: threat.type === "PHISHING",
              },
            }),
          });

          if (!saveResponse.ok) {
            console.warn("Could not save a threat history record.");
          }
        }
      } catch (error) {
        if (!cancelled) {
          console.error("Threat history sync failed:", error);
        }
      }
    };

    void syncThreatHistory();

    return () => {
      cancelled = true;
    };
  }, [userId, classificationThreats]);

  const threats = useMemo(
    () => [...classificationThreats, ...poc7FloodingThreats],
    [classificationThreats, poc7FloodingThreats]
  );

  const runPOC7Scan = useCallback(async () => {
    if (poc7ScanInProgressRef.current) return;
    poc7ScanInProgressRef.current = true;

    try {
      const startResponse = await fetch(`${API_BASE}/api/poc7/detect`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({}),
      });

      const startData = await startResponse.json();
      if (!startResponse.ok || !startData.job_id) {
        throw new Error(startData.error || `POC7 start failed (${startResponse.status}).`);
      }

      const jobId = startData.job_id;

      for (let attempt = 0; attempt < 120; attempt++) {
        await new Promise(resolve => window.setTimeout(resolve, 250));

        const response = await fetch(
          `${API_BASE}/api/poc7/status/${encodeURIComponent(jobId)}`,
          { credentials: "include" }
        );
        const data = await response.json();

        if (!response.ok) throw new Error(data.error || "POC7 status request failed.");
        if (data.processing) continue;
        if (data.success === false) throw new Error(data.error || "POC7 scan failed.");
        if (!Array.isArray(data.results)) throw new Error("Invalid POC7 results.");

        const mapped = mapPOC7Results(data.results);
        setPoc7FloodingThreats(mapped);

        try {
          localStorage.setItem(poc7CacheKey, JSON.stringify(mapped));
          localStorage.setItem(`${poc7CacheKey}:updated-at`, String(Date.now()));
        } catch (error) {
          console.warn("POC7 cache save failed:", error);
        }

        console.info(`POC7 completed: ${mapped.length} records.`);
        return;
      }

      console.warn("POC7 is still processing; cached results remain visible.");
    } catch (error) {
      console.error("POC7 background scan error:", error);
    } finally {
      poc7ScanInProgressRef.current = false;
    }
  }, [userId, poc7CacheKey]);

  useEffect(() => {
    if (!emailsLoaded || !userId) return;

    const poc7UpdatedAt = Number(localStorage.getItem(`${poc7CacheKey}:updated-at`)) || 0;
    if (Date.now() - poc7UpdatedAt < FLOODING_AUTO_REFRESH_MS) return;

    const timer = window.setTimeout(() => { void runPOC7Scan(); }, 0);
    return () => window.clearTimeout(timer);
  }, [runPOC7Scan, emailsLoaded, userId, poc7CacheKey]);

  useEffect(() => {
    window.dispatchEvent(new Event("smartmail-threat-queue-updated"));
  }, [threats]);


  const filteredThreats = useMemo(() => {
    const text = searchText.trim().toLowerCase();

    return threats.filter((threat) => {
      const matchesFilter = filter === "ALL" || threat.type === filter;

      const matchesRiskLevel =
        selectedRiskLevel === null ||
        selectedRiskLevel === "ALL" ||
        (threat.type === "FLOODING" &&
          String(threat.riskLevel || "").trim().toUpperCase() === selectedRiskLevel);

      return (
        matchesFilter &&
        matchesRiskLevel &&
        (
          threat.sender.toLowerCase().includes(text) ||
          threat.subject.toLowerCase().includes(text) ||
          threat.type.toLowerCase().includes(text) ||
          threat.category.toLowerCase().includes(text)
        )
      );
    });
  }, [threats, filter, selectedRiskLevel, searchText]);

  const queueDisplayThreats = useMemo(() => {
    const riskOrder: Record<string, number> = {
      HIGH: 0,
      MEDIUM: 1,
      LOW: 2,
    };

    return [...filteredThreats].sort((a, b) => {
      const aHasFeedback = ["SPAM", "PHISHING", "REVIEW"].includes(a.type);
      const bHasFeedback = ["SPAM", "PHISHING", "REVIEW"].includes(b.type);

      if (aHasFeedback !== bHasFeedback) {
        return aHasFeedback ? -1 : 1;
      }

      if (a.type === "FLOODING" && b.type === "FLOODING") {
        return (riskOrder[a.riskLevel || ""] ?? 3) -
               (riskOrder[b.riskLevel || ""] ?? 3);
      }

      return 0;
    });
  }, [filteredThreats]);

  const getThreatColor = (type: Threat["type"]) => {
    if (type === "PHISHING") return "#df4545";
    if (type === "FLOODING") return "#8a4de8";
    return "#c47b18";
  };


  const poc7HighRisk = poc7FloodingThreats.filter(t => t.riskLevel === "HIGH").length;
  const poc7MediumRisk = poc7FloodingThreats.filter(t => t.riskLevel === "MEDIUM").length;
  const poc7LowRisk = poc7FloodingThreats.filter(t => t.riskLevel === "LOW").length;
  const selectedPoc7Emails = selectedRiskLevel === null
    ? []
    : poc7FloodingThreats.filter(t =>
        selectedRiskLevel === "ALL" ||
        String(t.riskLevel || "").trim().toUpperCase() === selectedRiskLevel
      );
  const riskPageSize = 50;
  const riskTotalPages = Math.max(1, Math.ceil(selectedPoc7Emails.length / riskPageSize));
  const visiblePoc7Emails = selectedPoc7Emails.slice(
    (riskPage - 1) * riskPageSize,
    riskPage * riskPageSize
  );
  if (selectedRiskLevel !== null) {
    return (
      <div className="spam-phishing-page risk-detail-active">
        <section className="sp-section" aria-labelledby="poc7-risk-details-heading" style={{ marginTop: 0, background: "#0d1945", border: "1px solid #293c79", borderRadius: 15, padding: 24 }}>
          <button
            type="button"
            onClick={() => {
              setSelectedRiskLevel(null);
              setRiskPage(1);
              setFilter("ALL");
            }}
            style={{ background: "#263765", color: "#ffffff", border: "1px solid #52669e", borderRadius: 9, padding: "11px 18px", cursor: "pointer", marginBottom: 22, fontWeight: 700 }}
          >
            Back to threat overview
          </button>
          <h1 id="poc7-risk-details-heading" style={{ color: "#ffffff", margin: "0 0 8px" }}>
            {selectedRiskLevel === "ALL" ? "All Analysed Emails" : `${selectedRiskLevel} Risk Emails`}
          </h1>
          <p style={{ color: "#aab8dc", margin: "0 0 22px" }}>
            {selectedPoc7Emails.length} POC7 cached record{selectedPoc7Emails.length === 1 ? "" : "s"}
          </p>
          {visiblePoc7Emails.map((item) => (
            <article key={item.id} style={{ background: "#101936", border: "1px solid #293c79", borderRadius: 12, padding: 18, marginBottom: 13 }}>
              <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
                <div>
                  <h2 style={{ color: "#ffffff", fontSize: 16, margin: "0 0 6px" }}>{item.subject || "Subject unavailable"}</h2>
                  <p style={{ color: "#aab8dc", fontSize: 13, margin: 0 }}>{item.email || "Sender unavailable"}</p>
                </div>
                <strong style={{ color: item.riskLevel === "HIGH" ? "#ff777f" : item.riskLevel === "MEDIUM" ? "#f3bd62" : "#55d6a5" }}>
                  {item.riskLevel || "UNCLASSIFIED"} RISK
                </strong>
              </div>
              {item.reason && <p style={{ color: "#c8d2ef", margin: "12px 0 0" }}>{item.reason}</p>}
              {item.riskScore !== undefined && <p style={{ color: "#aab8dc", margin: "8px 0 0" }}>Risk score: {item.riskScore}</p>}
              {item.timestamp && <p style={{ color: "#8294c2", fontSize: 12, margin: "8px 0 0" }}>{item.timestamp}</p>}
            </article>
          ))}
          {selectedPoc7Emails.length === 0 && <p style={{ color: "#aab8dc" }}>No cached POC7 records match this risk level.</p>}
          {selectedPoc7Emails.length > riskPageSize && (
            <div style={{ display: "flex", justifyContent: "center", alignItems: "center", gap: 14, flexWrap: "wrap", marginTop: 20 }}>
              <button type="button" disabled={riskPage <= 1} onClick={() => setRiskPage(page => Math.max(1, page - 1))} aria-label="Previous POC7 page">Previous</button>
              <span style={{ color: "#aab8dc" }}>Page {riskPage} of {riskTotalPages} ? Showing {Math.min((riskPage - 1) * riskPageSize + 1, selectedPoc7Emails.length)}?{Math.min(riskPage * riskPageSize, selectedPoc7Emails.length)} of {selectedPoc7Emails.length}</span>
              <button type="button" disabled={riskPage >= riskTotalPages} onClick={() => setRiskPage(page => Math.min(riskTotalPages, page + 1))} aria-label="Next POC7 page">Next</button>
            </div>
          )}
        </section>
      </div>
    );
  }

  return (
    <div className={`spam-phishing-page${selectedThreat ? " risk-detail-active" : ""}`}>
      <style>{`
        .spam-phishing-page {
        .spam-phishing-page .sp-feedback-actions button {
          display: inline-flex !important;
          visibility: visible !important;
          opacity: 1 !important;
          min-height: 46px !important;
          font-size: 14px !important;
          font-weight: 700 !important;
          position: relative !important;
          z-index: 2 !important;
        }

        .spam-phishing-page .sp-feedback-actions button:first-child {
          background: #7046d9 !important;
          color: #ffffff !important;
          border: none !important;
        }

        .spam-phishing-page .sp-feedback-actions button:last-child {
          background: #ffffff !important;
          color: #334155 !important;
          border: 1px solid #64748b !important;
        }
          min-height: 100vh;
          width: 100%;
          box-sizing: border-box;
          background: #f7f8fc;
          color: #172033;
          font-family: Inter, Arial, sans-serif;
        }

        .spam-phishing-page,
        .spam-phishing-page * {
          box-sizing: border-box;
        }

        html[data-theme="dark"] .spam-phishing-page {
          background: #11111b !important;
          color: #eeeaf7 !important;
        }

        html[data-theme="dark"] .spam-phishing-page main {
          color: #eeeaf7 !important;
        }

        html[data-theme="dark"] .spam-phishing-page h1,
        html[data-theme="dark"] .spam-phishing-page h2,
        html[data-theme="dark"] .spam-phishing-page h3,
        html[data-theme="dark"] .spam-phishing-page strong {
          color: #eeeaf7 !important;
        }

        html[data-theme="dark"] .spam-phishing-page p,
        html[data-theme="dark"] .spam-phishing-page span {
          color: #b8b2c8;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-scan-banner {
          background: #202039 !important;
          border-color: #393958 !important;
          color: #c8c9ff !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-scan-banner strong,
        html[data-theme="dark"] .spam-phishing-page .sp-scan-banner p {
          color: #c8c9ff !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-scan-banner.has-error {
          background: #351f2a !important;
          border-color: #673442 !important;
          color: #ffb9c1 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-scan-banner.has-error strong,
        html[data-theme="dark"] .spam-phishing-page .sp-scan-banner.has-error p {
          color: #ffb9c1 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-stat-card,
        html[data-theme="dark"] .spam-phishing-page .sp-section {
          background: #1c1b29 !important;
          border-color: #343143 !important;
          color: #eeeaf7 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-stat-card > div:first-child span,
        html[data-theme="dark"] .spam-phishing-page .sp-stat-card > span {
          color: #aaa4b8 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-section-subtitle {
          color: #aaa4b8 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-risk-high {
          background: #38232d !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-risk-medium {
          background: #392f22 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-risk-low {
          background: #20352d !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-risk-high div,
        html[data-theme="dark"] .spam-phishing-page .sp-risk-high strong {
          color: #ff9da8 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-risk-medium div,
        html[data-theme="dark"] .spam-phishing-page .sp-risk-medium strong {
          color: #f2c27e !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-risk-low div,
        html[data-theme="dark"] .spam-phishing-page .sp-risk-low strong {
          color: #85d5a7 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-chart-grid {
          stroke: #393747 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-chart-axis {
          stroke: #615c70 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-chart-label {
          fill: #b8b2c8 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-chart-footnote {
          color: #aaa4b8 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-queue-header {
          border-bottom-color: #343143 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-threat-row {
          border-bottom-color: #343143 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-threat-subtitle,
        html[data-theme="dark"] .spam-phishing-page .sp-threat-category {
          color: #aaa4b8 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-search-box,
        html[data-theme="dark"] .spam-phishing-page .sp-filter-select,
        html[data-theme="dark"] .spam-phishing-page .sp-more-button {
          background: #242334 !important;
          border-color: #403b50 !important;
          color: #eeeaf7 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-search-input {
          background: transparent !important;
          color: #eeeaf7 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-search-input::placeholder {
          color: #928ba2 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-filter-select option {
          background: #242334;
          color: #eeeaf7;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-more-menu {
          background: #242334 !important;
          border-color: #403b50 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-more-menu button {
          color: #eeeaf7 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-more-menu button:hover {
          color: #aeb8ff !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-review-button {
          background: #292944 !important;
          border-color: #48466f !important;
          color: #b9c0ff !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-demo-tag {
          background: #343143 !important;
          color: #c4bfd0 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-risk-score-tag {
          background: #302747 !important;
          color: #c7adff !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-threat-icon-phishing {
          background: #40252e !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-threat-icon-flooding {
          background: #302747 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-threat-icon-spam {
          background: #403323 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-threat-type-phishing {
          background: #40252e !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-threat-type-flooding {
          background: #302747 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-threat-type-spam {
          background: #403323 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-modal {
          background: #1c1b29 !important;
          color: #eeeaf7 !important;
          border: 1px solid #393447;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-modal-info {
          background: #242334 !important;
          color: #eeeaf7 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-modal-info p {
          color: #aaa4b8 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-modal-description {
          color: #c0bacd !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-phishing-notice {
          background: #40252e !important;
          color: #ffb3bd !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-flooding-notice {
          background: #302747 !important;
          color: #d0b9ff !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-modal-close {
          color: #c7c1d2 !important;
        }

        html[data-theme="dark"] .spam-phishing-page .sp-empty-state {
          color: #aaa4b8 !important;
        }

        html[data-theme="dark"] .spam-phishing-page button:focus-visible,
        html[data-theme="dark"] .spam-phishing-page input:focus-visible,
        html[data-theme="dark"] .spam-phishing-page select:focus-visible {
          outline: 2px solid #818cf8;
          outline-offset: 2px;
        }

        @media (max-width: 700px) {
          .spam-phishing-page main {
            padding: 22px 16px !important;
          }
        }
      `}</style>

      <main
        style={{
          padding: "30px 28px",
          width: "100%",
          maxWidth: "none",
          boxSizing: "border-box",
          margin: 0,
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 16,
            flexWrap: "wrap",
          }}
        >
          <div>
            <h1 style={{ fontSize: 28, margin: "0 0 8px" }}>
              Spam / Phishing
            </h1>
            
          </div>

          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <div style={{ position: "relative" }}>
              <button
                type="button"
                aria-label="More options"
                className="sp-more-button"
                onClick={() => setShowMoreOptions((open) => !open)}
                style={{
                  border: "1px solid #e5e8f0",
                  background: "#fff",
                  borderRadius: 10,
                  width: 42,
                  height: 42,
                  cursor: "pointer",
                }}
              >
                <MoreVertical size={19} />
              </button>

              {showMoreOptions && (
                <div
                  className="sp-more-menu"
                  style={{
                    position: "absolute",
                    right: 0,
                    top: 46,
                    background: "#fff",
                    border: "1px solid #e5e8f0",
                    borderRadius: 10,
                    padding: 12,
                    width: 180,
                    zIndex: 10,
                  }}
                >
                  <button
                    type="button"
                    onClick={() => {
                      setSearchText("");
                      setFilter("ALL");
                      setSelectedRiskLevel(null);
                      setShowMoreOptions(false);
                    }}
                    style={{
                      border: 0,
                      background: "transparent",
                      cursor: "pointer",
                    }}
                  >
                    Reset filters
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>

        {overrideValidationStatus !== "validated" && (
          <div role="status" className="sp-scan-banner">
            {overrideValidationStatus === "pending"
              ? "Verifying saved Inbox overrides. Phishing warnings remain visible while verification is pending."
              : "Saved Inbox overrides could not be verified. Phishing warnings remain visible; counts are unavailable."}
          </div>
        )}

        <div
          className="sp-summary-grid"
          style={{
            display: "grid",

            gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
            gap: 18,
            marginTop: 0,
          }}
        >
          {[
            {
              title: "Emails Analysed",
              level: "ALL",
              value: poc7FloodingThreats.length,
              icon: <Mail size={25} />,
              color: "#818cf8",
              subtitle: "Gmail records processed",
            },
            {
              title: "High Risk",
              level: "HIGH",
              value: poc7HighRisk,
              icon: <ShieldAlert size={25} />,
              color: "#e34d59",
              subtitle: "High-risk emails",
            },
            {
              title: "Medium Risk",
              level: "MEDIUM",
              value: poc7MediumRisk,
              icon: <AlertTriangle size={25} />,
              color: "#e5a23b",
              subtitle: "Medium-risk emails",
            },
            {
              title: "Low Risk",
              level: "LOW",
              value: poc7LowRisk,
              icon: <Ban size={25} />,
              color: "#35b889",
              subtitle: "Low-risk emails",
            },
          ].map((card) => (
            <button
              key={card.title}
              type="button"
              className="sp-stat-card"
              aria-label={`Show ${card.title.toLowerCase()} flooding records`}
              aria-pressed={filter === "FLOODING" && selectedRiskLevel === card.level}
              onClick={() => {
                setFilter("FLOODING");
                setRiskPage(1);
                setSelectedRiskLevel(card.level);
              }}
              style={{
                textAlign: "left",
                width: "100%",
                cursor: "pointer",
                background: "linear-gradient(135deg, #111e50, #101936)",
                border: `2px solid ${card.color}`,
                borderRadius: 13,
                padding: "15px 18px",
                minWidth: 0,
                minHeight: 124,
                color: "#ffffff",
                boxShadow: "0 4px 16px rgba(0,0,0,0.18)",
                display: "flex",
                flexDirection: "column",
                justifyContent: "center",
                gap: 7,
              }}
            >
              <div style={{
                display: "flex",
                alignItems: "center",
                gap: 10,
                color: card.color,
              }}>
                <span style={{
                  width: 38,
                  height: 38,
                  borderRadius: 11,
                  display: "inline-flex",
                  alignItems: "center",
                  justifyContent: "center",
                  background: `${card.color}22`,
                }}>
                  {card.icon}
                </span>
                <span style={{ fontSize: 15, fontWeight: 750 }}>
                  {card.title}
                </span>
              </div>
              <div style={{
                fontSize: 30,
                fontWeight: 800,
                color: "#ffffff",
                paddingLeft: 2,
              }}>
                {card.value}
              </div>
            </button>
          ))}
        </div>
<div className="sp-analysis-grid" style={{display:"grid",gridTemplateColumns:"minmax(0,1.2fr) minmax(0,0.8fr)",gap:18,alignItems:"stretch",marginTop:22}}><section
          className="sp-section"
          style={{
            background: "#0d1945",
            border: "1px solid #293c79",
            borderRadius: 15,
            marginTop: 0,
            padding: 22,
          }}
        >


          <h2 style={{ fontSize: 18, margin: "0 0 18px", color: "#ffffff" }}>Risk Level Chart</h2>
          {(() => {
            

            const chartData = [
              { label: "High Risk", value: poc7HighRisk, color: "#493078" },
              { label: "Medium Risk", value: poc7MediumRisk, color: "#493078" },
              { label: "Low Risk", value: poc7LowRisk, color: "#493078" },
            ];

            const maximum = Math.max(poc7HighRisk, poc7MediumRisk, poc7LowRisk, 1);
            const chartMaximum = Math.ceil(maximum * 1.2);
            const chartHeight = 230;
            const chartWidth = 540;
            const leftPadding = 48;
            const rightPadding = 20;
            const topPadding = 25;
            const bottomPadding = 42;
            const plotHeight =
              chartHeight - topPadding - bottomPadding;
            const plotWidth =
              chartWidth - leftPadding - rightPadding;
            const barWidth = 70;
            const gap = (plotWidth - barWidth * 3) / 4;

            return (
              <div style={{ width: "100%", overflowX: "auto" }}>
                <svg
                  viewBox={`0 0 ${chartWidth} ${chartHeight}`}
                  role="img"
                  aria-label={`POC7 risk level bar graph. High risk: ${poc7HighRisk}, Medium risk: ${poc7MediumRisk}, Low risk: ${poc7LowRisk}.`}
                  style={{
                    display: "block",
                    width: "100%",
                    minWidth: 320,
                    maxWidth: 650,
                    margin: "0 auto",
                  }}
                >
                  {[0, 1, 2, 3, 4].map((step) => {
                    const value = Math.ceil(
                      (chartMaximum * step) / 4
                    );
                    const y =
                      topPadding +
                      plotHeight -
                      (plotHeight * step) / 4;

                    return (
                      <g key={step}>
                        <line
                          className="sp-chart-grid"
                          x1={leftPadding}
                          y1={y}
                          x2={chartWidth - rightPadding}
                          y2={y}
                          stroke="#e9ebf2"
                          strokeWidth="1"
                          strokeDasharray="4 4"
                        />
                        <text
                          className="sp-chart-label"
                          x={leftPadding - 10}
                          y={y + 4}
                          textAnchor="end"
                          fontSize="11"
                          fill="#8992a5"
                        >
                          {value}
                        </text>
                      </g>
                    );
                  })}

                  <line
                    className="sp-chart-axis"
                    x1={leftPadding}
                    y1={topPadding + plotHeight}
                    x2={chartWidth - rightPadding}
                    y2={topPadding + plotHeight}
                    stroke="#cfd4df"
                    strokeWidth="1.5"
                  />

                  {chartData.map((item, index) => {
                    const barHeight =
                      (item.value / chartMaximum) * plotHeight;
                    const x =
                      leftPadding +
                      gap * (index + 1) +
                      barWidth * index;
                    const y =
                      topPadding + plotHeight - barHeight;

                    return (
                      <g key={item.label}>
                        <rect
                          x={x}
                          y={
                            item.value > 0
                              ? y
                              : topPadding + plotHeight - 2
                          }
                          width={barWidth}
                          height={item.value > 0 ? barHeight : 2}
                          rx="7"
                          fill="#493078"
                        />

                        <text
                          x={x + barWidth / 2}
                          y={
                            item.value > 0
                              ? Math.max(y - 9, 14)
                              : topPadding + plotHeight - 10
                          }
                          textAnchor="middle"
                          fontSize="13"
                          fontWeight="700"
                          fill="#ffffff"
                        >
                          {item.value}
                        </text>

                        <text
                          className="sp-chart-label"
                          x={x + barWidth / 2}
                          y={chartHeight - 15}
                          textAnchor="middle"
                          fontSize="11"
                          fontWeight="600"
                          fill="#596579"
                        >
                          {item.label}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            );
          })()}

          <p
            className="sp-chart-footnote"
            style={{
              fontSize: 11,
              color: "#8992a5",
              margin: "8px 0 0",
              textAlign: "center",
            }}
          >
            
          </p>
        </section>
<section
          className="sp-section"
          style={{
            background: "#0d1945",
            border: "1px solid #293c79",
            borderRadius: 15,
            marginTop: 0,
            padding: 20,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10, borderBottom: "1px solid #293963", paddingBottom: 14, marginBottom: 8 }}>
            <span style={{ color: "#a855f7", fontSize: 24 }}>{"\u24D8"}</span>
            <h2 style={{ fontSize: 19, margin: 0, color: "#ffffff" }}>Detection Details</h2>
          </div>
          {[
            { label: "Detection Windows", value: "1, 5, 10, 30, 60 minutes" },
            { label: "Scoring Range", value: "0 - 100" },
            { label: "Adaptive Baseline", value: "Inactive; historical baseline unverified. Absolute-volume fallback used." },
          ].map((item) => (
            <div key={item.label} style={{ display: "grid", gridTemplateColumns: "minmax(150px, 0.42fr) 1fr", alignItems: "center", gap: 12, padding: "15px 8px", borderBottom: "1px solid #293963", color: "#ffffff", fontSize: 14 }}>
              <span style={{ color: "#d5def5", fontWeight: 600 }}>{item.label}</span>
              <span style={{ color: "#ffffff" }}>{item.value}{item.label === "Adaptive Baseline" && <span style={{ color: "#a855f7", fontSize: 19, marginLeft: 10 }}>{"\u24D8"}</span>}</span>
            </div>
          ))}
        </section>
</div>

                {(filter === "ALL" || filter === "FLOODING") && (
          <section
            className="sp-section"
            style={{
              background: "#1d1b2b",
              border: "1px solid #343244",
              borderRadius: 15,
              marginTop: 0,
              overflow: "hidden",
            }}
          >
            <div style={{ padding: "16px 18px 12px", borderBottom: "1px solid #343244" }}>
              <h2 style={{ color: "#ffffff", fontSize: 14, margin: 0 }}>
                Detected Flooding Activity
              </h2>
              <p style={{ color: "#aab5d1", fontSize: 10, margin: "4px 0 0" }}>Email flooding detection results</p>
            </div>

            {queueDisplayThreats.filter((threat) => threat.type === "FLOODING").length === 0 ? (
              <div style={{ padding: 30, textAlign: "center", color: "#aab7d5" }}>
                No flooding activity found.
              </div>
            ) : (
              <div style={{ overflowX: "auto" }}>
                <table style={{ width: "100%", borderCollapse: "collapse", minWidth: 700 }}>
                  <thead>
                    <tr style={{ background: "#0b2558", textAlign: "left" }}>
                      {["SENDER", "SUBJECT", "RISK LEVEL", "RISK SCORE", "DETECTED AT", "ACTION"].map((heading) => (
                        <th key={heading} style={{ padding: "13px 12px", color: "#aab5d1", fontSize: 8 }}>{heading}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>


                    {queueDisplayThreats.filter((threat) => threat.type === "FLOODING").map((threat) => (
                      <tr key={`flooding-${threat.id}`} style={{ borderTop: "1px solid #343244" }}>
                        <td style={{ padding: 16, color: "#fff" }}>{threat.sender}</td>
                        <td style={{ padding: 16, color: "#d5def2" }}>{threat.subject}</td>
                        <td style={{ padding: 16, color: "#ffc66d" }}>{threat.riskLevel || "Unavailable"}</td>
                        <td style={{ padding: 16, color: "#d5def2" }}>{threat.riskScore ?? "Unavailable"}</td>
                        <td style={{ padding: 16, color: "#aab7d5" }}>{threat.timestamp ? new Date(threat.timestamp).toLocaleString() : "Unavailable"}</td>
                        <td style={{ padding: 16 }}>
                          <button type="button" onClick={() => setSelectedThreat(threat)} style={{ background: "#24194a", color: "#d8c5ff", border: "1px solid #7354b8", borderRadius: 7, padding: "8px 12px", cursor: "pointer" }}>Review <ChevronRight size={14} /></button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

                
      </main>

      {feedbackThreat && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 300,
            background: "#11182788",
            display: "grid",

            placeItems: "center",
            padding: 16,
          }}
          onClick={() => setFeedbackThreat(null)}
        >
          <section
            className="sp-modal feedback-contrast-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="feedback-title"
            onClick={(event) => event.stopPropagation()}
            style={{
              background: "#fff",
              color: "#222",
              borderRadius: 16,
              padding: 24,
              width: "100%",
              maxWidth: 430,
              maxHeight: "90vh",
              overflowY: "auto",
            }}
          >
            <h2 id="feedback-title" className="feedback-contrast-copy">Share your feedback</h2>
            <p className="feedback-contrast-copy">Was this {feedbackThreat.type} classification helpful?</p>

            <label className="feedback-contrast-choice" style={{ display: "block", marginBottom: 10 }}>
              <input
                type="radio"
                checked={feedbackType === "HELPFUL"}
                onChange={() => { setFeedbackType("HELPFUL"); setMoveToInbox(false); }}
              /> Helpful
            </label>

            <label className="feedback-contrast-choice" style={{ display: "block", marginBottom: 12 }}>
              <input
                type="radio"
                checked={feedbackType === "NOT_HELPFUL"}
                onChange={() => setFeedbackType("NOT_HELPFUL")}
              /> Not helpful
            </label>

            {feedbackType === "NOT_HELPFUL"
              && (feedbackThreat.type === "PHISHING" || feedbackThreat.type === "SPAM") && (
              <label className="feedback-contrast-choice" style={{ display: "flex", gap: 8, alignItems: "flex-start", margin: "8px 0 14px" }}>
                <input
                  type="checkbox"
                  checked={reportIncorrect}
                  onChange={(event) => { setReportIncorrect(event.target.checked); if (!event.target.checked) setMoveToInbox(false); }}
                  style={{ marginTop: 3 }}
                />
                <span>{feedbackThreat.type === "PHISHING"
                  ? "Report this as an incorrect Phishing classification and recheck this email. Confirm the Inbox move below only if you want to move it despite the AI Phishing classification."
                  : "Report this as an incorrect Spam classification and recheck this email before moving it to Safe."}</span>
              </label>
            )}

            {feedbackType === "NOT_HELPFUL" && reportIncorrect && feedbackThreat.type === "PHISHING" && (
              <label className="feedback-contrast-choice" style={{ display: "flex", gap: 8, alignItems: "flex-start", margin: "8px 0 14px" }}>
                <input type="checkbox" checked={moveToInbox} onChange={(event) => setMoveToInbox(event.target.checked)} style={{ marginTop: 3 }} />
                <span>Confirm: move this email to Inbox despite its AI Phishing classification. The Phishing warning remains.</span>
              </label>
            )}

            <textarea
              value={feedbackComment}
              onChange={(event) => setFeedbackComment(event.target.value)}
              placeholder="Additional comments (optional)"
              rows={4}
              style={{ width: "100%", padding: 10, borderRadius: 8 }}
            />

            {feedbackError && (
              <p style={{ color: "#c62828" }}>{feedbackError}</p>
            )}
            {feedbackMessage && (
              <p role="status" aria-live="polite" style={{ color: feedbackOutcomeStatus === "retained" || feedbackOutcomeStatus === "unknown" || feedbackOutcomeStatus === "reassessment-failed" ? "#fbbf24" : "#55d99a" }}>{feedbackMessage}</p>
            )}

            <div
              className="sp-feedback-actions"
              style={{
                display: "flex",
                gap: 12,
                marginTop: 0,
                justifyContent: "flex-end",
                alignItems: "center",
                width: "100%",
                flexWrap: "wrap",
              }}
            >
              <button
                type="button"
                disabled={feedbackSubmitting || !!feedbackMessage}
                onClick={submitFeedback}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  justifyContent: "center",
                  minWidth: 145,
                  minHeight: 46,
                  padding: "12px 20px",
                  border: "none",
                  borderRadius: 9,
                  backgroundColor: "#7046d9",
                  color: "#ffffff",
                  fontSize: 14,
                  fontWeight: 700,
                  cursor: feedbackSubmitting || !!feedbackMessage
                    ? "not-allowed"
                    : "pointer",
                  opacity: feedbackSubmitting || !!feedbackMessage ? 0.65 : 1,
                }}
              >
                {feedbackSubmitting ? "Submitting..." : "Submit Feedback"}
              </button>

              <button
                type="button"
                onClick={() => setFeedbackThreat(null)}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  justifyContent: "center",
                  minWidth: 105,
                  minHeight: 46,
                  padding: "12px 20px",
                  border: "1px solid #64748b",
                  borderRadius: 9,
                  backgroundColor: "#ffffff",
                  color: "#334155",
                  fontSize: 14,
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                {feedbackMessage || feedbackError ? "Close" : "Cancel"}
              </button>
            </div>
          </section>
        </div>
      )}

      {selectedThreat && (
        <div
          role="presentation"
          onClick={() => setSelectedThreat(null)}
          style={{
            position: "fixed",
            inset: 0,
            background: "#11182766",
            zIndex: 200,
            display: "grid",

            placeItems: "center",
            padding: 16,
          }}
        >
          <section
            className="sp-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="threat-detail-title"
            onClick={(event) => event.stopPropagation()}
            style={{
              width: "100%",
              maxWidth: 540,
              background: "#fff",
              borderRadius: 16,
              padding: 24,
              boxShadow: "0 20px 60px #0002",
              maxHeight: "90vh",
              overflowY: "auto",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                gap: 12,
              }}
            >
              <div>
                <span
                  style={{
                    fontSize: 11,
                    fontWeight: 800,
                    color: getThreatColor(selectedThreat.type),
                  }}
                >
                  {selectedThreat.type}
                </span>

                <h2
                  id="threat-detail-title"
                  style={{ fontSize: 20, margin: "8px 0" }}
                >
                  {selectedThreat.sender}
                </h2>
              </div>

              <button
                type="button"
                aria-label="Close threat details"
                className="sp-modal-close"
                onClick={() => setSelectedThreat(null)}
                style={{
                  border: 0,
                  background: "transparent",
                  cursor: "pointer",
                  alignSelf: "flex-start",
                }}
              >
                <X size={20} />
              </button>
            </div>

            <div
              className="sp-modal-info"
              style={{
                background: "#f7f8fc",
                borderRadius: 10,
                padding: 14,
                marginTop: 12,
              }}
            >
              <p
                style={{
                  fontSize: 12,
                  color: "#778197",
                  margin: "0 0 5px",
                }}
              >
                SUBJECT
              </p>
              <strong>{selectedThreat.subject}</strong>

              <p
                style={{
                  fontSize: 12,
                  color: "#778197",
                  margin: "15px 0 5px",
                }}
              >
                SENDER
              </p>

              <p
                style={{
                  fontSize: 13,
                  margin: 0,
                  overflowWrap: "anywhere",
                }}
              >
                {selectedThreat.email}
              </p>

              <p
                style={{
                  fontSize: 12,
                  color: "#778197",
                  margin: "15px 0 5px",
                }}
              >
                CATEGORY
              </p>

              <p style={{ fontSize: 13, margin: 0 }}>
                {selectedThreat.category}
              </p>

              {selectedThreat.riskScore !== undefined && (
                <>
                  <p
                    style={{
                      fontSize: 12,
                      color: "#778197",
                      margin: "15px 0 5px",
                    }}
                  >
                    RISK SCORE
                  </p>
                  <strong>{selectedThreat.riskScore}</strong>
                </>
              )}
            </div>

            <h3 style={{ fontSize: 14, marginTop: 20 }}>
              Detection details
            </h3>

            <p
              className="sp-modal-description"
              style={{
                color: "#667085",
                fontSize: 13,
                lineHeight: 1.7,
              }}
            >
              {selectedThreat.reason}
            </p>

            {(selectedThreat.type === "PHISHING" || selectedThreat.type === "SPAM")
              && selectedThreat.emailId && (
              <button
                type="button"
                onClick={() => {
                  setFeedbackType("HELPFUL");
                  setReportIncorrect(false);
                  setMoveToInbox(false);
                  setFeedbackComment("");
                  setFeedbackMessage("");
                  setFeedbackError("");
                  setFeedbackOutcomeStatus(null);
                  setFeedbackThreat(selectedThreat);
                  setSelectedThreat(null);
                }}
                style={{ marginTop: 12, padding: "9px 14px", borderRadius: 8, border: "1px solid #64748b", background: "#fff", color: "#1f2937", cursor: "pointer" }}
              >
                Give feedback
              </button>
            )}

            {selectedThreat.type === "PHISHING" && (
              <p
                className="sp-phishing-notice"
                style={{
                  display: "flex",
                  gap: 8,
                  alignItems: "flex-start",
                  padding: 12,
                  background: "#fff1f1",
                  borderRadius: 9,
                  color: "#ff7180",
                  fontSize: 12,
                  lineHeight: 1.6,
                }}
              >
                <AlertTriangle size={17} />
                Do not click links or provide passwords, OTPs, or card details
                in suspicious messages.
              </p>
            )}

            {selectedThreat.type === "FLOODING" && (
              <p
                className="sp-flooding-notice"
                style={{
                  display: "flex",
                  gap: 8,
                  alignItems: "flex-start",
                  padding: 12,
                  background: "#f3edff",
                  borderRadius: 9,
                  color: "#7046d9",
                  fontSize: 12,
                  lineHeight: 1.6,
                }}
              >
                <Activity size={17} />
                POC7 Candidate4 is reporting a possible email-flooding pattern. This is
                report-only: no email has been moved or deleted.
              </p>
            )}

            <button
              type="button"
              onClick={() => setSelectedThreat(null)}
              style={{
                width: "100%",
                marginTop: 12,
                padding: 12,
                border: 0,
                borderRadius: 9,
                background: "#4d5fe5",
                color: "#fff",
                fontWeight: 700,
                cursor: "pointer",
              }}
            >
              Close details
            </button>
          </section>
        </div>
      )}
    </div>
  );
}












