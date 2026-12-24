import { API_BASE } from "../api";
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
  Search,
  MoreVertical,
  X,
  Ban,
  RefreshCw,
  Activity,
} from "lucide-react";

type SpamPhishingProps = {
  userId?: string;
  onAddAnotherAccount?: () => void;
};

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
  isDemo?: boolean;
  riskScore?: number;
  timestamp?: string;
};

type GmailEmail = {
  id: string | number | undefined;
  email_id: string | number | undefined;
  sender?: string;
  subject?: string;
  preview?: string;
  time?: string;
  read_status?: string;
};
type CachedClassificationEmail = {
  id: string | number | undefined;
  email_id: string | number | undefined;
  sender?: string;
  address?: string;
  subject?: string;
  preview?: string;
  body?: string;
  time?: string;
  status?: string;
  phishingStatus?: string;
};

type POC6Result = {
    id?: string | number;
sender?: string;
  subject?: string;
  timestamp?: string;
  risk_level?: string;
  risk_score?: number;
  classification?: string;
  reasons?: string[] | string;
  email_count?: number;
  similar_count?: number;
};

type POC6Response = {
  success?: boolean;
  error?: string;
  message?: string;
  emails_analysed?: number;
  summary?: {
    high_risk?: number;
    medium_risk?: number;
    low_risk?: number;
  };
  results?: POC6Result[];
  action?: string;
};

export const SMARTMAIL_THREAT_QUEUE_KEY = "smartmail_threat_queue";

// HTTPS matches the Flask server address.


const demoThreats: Threat[] = [
  {
    id: 3,
    sender: "SBI Net Banking",
    subject: "URGENT: Your account has been suspended",
    type: "PHISHING",
    email: "noreply@sbi-secure-alerts.xyz",
    category: "Banking / Finance",
    isDemo: true,
    reason:
      "Demonstration phishing example. It uses urgent language and a suspicious sender domain to create pressure.",
  },
  {
    id: 4,
    sender: "HDFC Credit Cards",
    subject: "Action Required: Card Verification",
    type: "PHISHING",
    email: "verify@hdfc-card-alert.example",
    category: "Banking / Finance",
    isDemo: true,
    reason:
      "Demonstration phishing example. It requests card verification and uses pressure to encourage immediate action.",
  },
  {
    id: 5,
    sender: "ICICI Bank Security",
    subject: "Unusual Login Activity ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â Verify Your Account",
    type: "PHISHING",
    email: "security@icici-account-alert.example",
    category: "Banking / Finance",
    isDemo: true,
    reason:
      "Demonstration phishing example. It uses an account-security warning and requests verification through a suspicious sender domain.",
  },
  {
    id: 6,
    sender: "Amazon Account Support",
    subject: "Your Account Has Been Temporarily Locked",
    type: "PHISHING",
    email: "support@amazon-security-alert.example",
    category: "Online Shopping",
    isDemo: true,
    reason:
      "Demonstration phishing example. It uses an account-lock warning to create urgency and encourage the recipient to verify account details.",
  },
];

function convertTimestamp(value: string | undefined): string | null {
  if (!value) return null;

  const parsed = new Date(value);

  if (Number.isNaN(parsed.getTime())) return null;

  return parsed.toISOString();
}

function getReasons(value: POC6Result["reasons"]): string {
  if (Array.isArray(value)) return value.join(" ");
  if (typeof value === "string") return value;

  return "POC6 identified an email-flooding pattern. Review the detection result.";
}

function mapPOC6Results(results: POC6Result[]): Threat[] {
  return results.map((result, index) => ({
    id: result.id ?? (10000 + index),
    sender: result.sender || "Unknown sender",
    subject: result.subject || "Email flooding alert",
    type: "FLOODING",
    riskLevel: String(result.risk_level || "").trim().toUpperCase(),
    email: result.sender || "Sender unavailable",
    category: "POC6 Email Flooding",
    reason: getReasons(result.reasons),
    riskScore:
      typeof result.risk_score === "number"
        ? result.risk_score
        : undefined,
    timestamp: result.timestamp,
  }));
}

export default function SpamPhishing({ userId }: SpamPhishingProps) {
  const [selectedThreat, setSelectedThreat] = useState<Threat | null>(null);
const [selectedRiskLevel, setSelectedRiskLevel] = useState<"HIGH" | "MEDIUM" | "LOW" | null>(null);
void selectedRiskLevel;
  const [searchText, setSearchText] = useState("");
  const [filter, setFilter] = useState<
    "ALL" | "PHISHING" | "REVIEW" | "SPAM" | "FLOODING"
  >("ALL");
  const [showMoreOptions, setShowMoreOptions] = useState(false);

  const [feedbackThreat, setFeedbackThreat] = useState<Threat | null>(null);
  const [feedbackType, setFeedbackType] = useState<"HELPFUL" | "NOT_HELPFUL">("HELPFUL");
  const [feedbackComment, setFeedbackComment] = useState("");
  const [feedbackSubmitting, setFeedbackSubmitting] = useState(false);
  const [feedbackMessage, setFeedbackMessage] = useState("");
  const [feedbackError, setFeedbackError] = useState("");

  const submitFeedback = async () => {
    if (!feedbackThreat?.emailId || feedbackSubmitting) return;

    setFeedbackSubmitting(true);
    setFeedbackError("");
    setFeedbackMessage("");

    try {
      const response = await fetch(`${API_BASE}/api/feedback`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email_id: feedbackThreat.emailId,
          classification: feedbackThreat.type,
          feedback_type: feedbackType,
          comment: feedbackComment.trim(),
        }),
      });

      const data = await response.json();

      if (!response.ok || data.success === false) {
        throw new Error(data.message || data.error || "Could not submit feedback.");
      }

      setFeedbackMessage("Thank you! Your feedback was submitted successfully.");
    } catch (error) {
      setFeedbackError(
        error instanceof Error ? error.message : "Could not submit feedback."
      );
    } finally {
      setFeedbackSubmitting(false);
    }
  };

  const [floodingThreats, setFloodingThreats] = useState<Threat[]>([]);
  const [classificationThreats, setClassificationThreats] = useState<Threat[]>([]);
  const loadClassificationThreats = useCallback(() => {
    try {
      if (!userId) {
        setClassificationThreats([]);
        return;
      }

      const cacheKey = `smartmail_classified_emails_v10_user_${userId}`;
      const raw = localStorage.getItem(cacheKey);
      const cached: CachedClassificationEmail[] = raw ? JSON.parse(raw) : [];

      if (!Array.isArray(cached)) {
        setClassificationThreats([]);
        return;
      }

      const mapped: Threat[] = cached.flatMap((email, index) => {
        const phishing = String(email.phishingStatus ?? "").toLowerCase();
        const spamStatus = String(email.status ?? "").toLowerCase();

        let type: Threat["type"];

        if (phishing === "phishing") {
          type = "PHISHING";
        } else if (phishing === "review") {
          type = "REVIEW";
        } else if (spamStatus === "spam") {
          type = "SPAM";
        } else {
          return [];
        }

        const sender = email.sender || email.address || "Unknown sender";

        return [{
          id: `classified-${email.id ?? email.email_id ?? index}`,
          emailId: String(email.id ?? email.email_id ?? ""),
          sender,
          subject: email.subject || "(No subject)",
          type,
          email: email.address || sender,
          category: type === "REVIEW" ? "POC3 Review" :
                    type === "PHISHING" ? "POC3 Phishing" : "POC2 Spam",
          reason: type === "REVIEW"
            ? "POC3 recommends manual review. This is not a confirmed phishing result."
            : type === "PHISHING"
              ? "Flagged as phishing by POC3."
              : "Flagged as spam by POC2.",
          timestamp: convertTimestamp(email.time) ?? undefined,
        }];
      });

      setClassificationThreats(mapped);
    } catch (error) {
      console.error("Could not load POC2/POC3 classifications:", error);
    }
  }, [userId]);

  useEffect(() => {
    loadClassificationThreats();

    window.addEventListener("smartmail-classifications-updated", loadClassificationThreats);
    window.addEventListener("focus", loadClassificationThreats);

    return () => {
      window.removeEventListener("smartmail-classifications-updated", loadClassificationThreats);
      window.removeEventListener("focus", loadClassificationThreats);
    };
  }, [loadClassificationThreats]);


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

        const savedThreats: Threat[] = Array.isArray(data.threats)
          ? data.threats.flatMap((saved: Record<string, unknown>, index: number) => {
              const type = String(saved.type || "").toUpperCase();
              const emailId = String(saved.emailId || scannedIds[index] || "");

              if (
                (type !== "SPAM" && type !== "PHISHING") ||
                !emailId
              ) {
                return [];
              }

              return [{
                id: saved.id as string | number ?? `history-${emailId}`,
                emailId,
                sender: String(saved.sender || "Unknown sender"),
                subject: String(saved.subject || "(No subject)"),
                type,
                email: String(saved.email || saved.sender || ""),
                category: String(saved.category || type),
                reason: String(saved.reason || "Restored from saved threat history."),
                timestamp: convertTimestamp(saved.time as string) ?? undefined,
              }];
            })
          : [];

        if (savedThreats.length > 0) {
          setClassificationThreats((current) => {
            const existingIds = new Set(
              current.map((threat) => threat.emailId).filter(Boolean)
            );

            return [
              ...current,
              ...savedThreats.filter(
                (threat) => !existingIds.has(threat.emailId)
              ),
            ];
          });
        }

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

  const [emailsAnalysed, setEmailsAnalysed] = useState(0);
  const [highRisk, setHighRisk] = useState(0);
  const [mediumRisk, setMediumRisk] = useState(0);
  const [lowRisk, setLowRisk] = useState(0);
  const [scanLoading, setScanLoading] = useState(false);
  const [scanMessage, setScanMessage] = useState(
    "POC6 scan has not been run yet."
  );
  const [scanError, setScanError] = useState("");

  const scanInProgressRef = useRef(false);

  const threats = useMemo(() => [...classificationThreats, ...floodingThreats, ...demoThreats], [classificationThreats, floodingThreats]);

  const runPOC6Scan = useCallback(async () => {
    if (scanInProgressRef.current) return;

    scanInProgressRef.current = true;

    setScanLoading(true);
    setScanError("");
    setScanMessage("Loading Gmail records...");

    try {
      const inboxResponse = await fetch(`${API_BASE}/api/poc1/emails`, { credentials: "include" });

      if (!inboxResponse.ok) {
        throw new Error(
          `Could not load Gmail records. Backend returned ${inboxResponse.status}.`
        );
      }

      const inboxData = await inboxResponse.json();

      const rawEmails: GmailEmail[] = Array.isArray(inboxData)
        ? inboxData
        : Array.isArray(inboxData.emails)
          ? inboxData.emails
          : Array.isArray(inboxData.data)
            ? inboxData.data
            : [];

      if (!rawEmails.length) {
        throw new Error(
          "No Gmail records were returned by POC1. Check the Gmail connection and CSV."
        );
      }

      setScanMessage(
        `Preparing ${rawEmails.length} Gmail records for POC6...`
      );

      const emailsForPOC6 = rawEmails
        .map((email) => {
          const timestamp = convertTimestamp(email.time);

          if (!email.sender || !timestamp) return null;

          return {
            sender: email.sender,
            subject: email.subject || "",
            body: email.preview || "",
            timestamp,
          };
        })
        .filter(
          (
            email
          ): email is {
            sender: string;
            subject: string;
            body: string;
            timestamp: string;
          } => email !== null
        );

      if (!emailsForPOC6.length) {
        throw new Error(
          "No valid email records with sender and readable timestamps were found."
        );
      }

      setScanMessage(
        `Running POC6 on ${emailsForPOC6.length} Gmail records...`
      );

      const combinedResults: POC6Result[] = [];
      let analysedTotal = 0;
      let highRiskTotal = 0;
      let mediumRiskTotal = 0;
      let lowRiskTotal = 0;

      const batchSize = 500;
      const totalBatches = Math.ceil(emailsForPOC6.length / batchSize);

      for (let start = 0; start < emailsForPOC6.length; start += batchSize) {
        const batch = emailsForPOC6.slice(start, start + batchSize);
        const batchNumber = Math.floor(start / batchSize) + 1;

        setScanMessage(
          `Running POC6 batch ${batchNumber} of ${totalBatches} (${batch.length} emails)...`
        );

        const poc6Response = await fetch(`${API_BASE}/api/poc6/detect`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            emails: batch,
          }),
        });

        const data: POC6Response = await poc6Response.json();

        if (!poc6Response.ok || data.success === false) {
          throw new Error(
            data.error ||
              data.message ||
              `POC6 batch ${batchNumber} failed with status ${poc6Response.status}.`
          );
        }

        if (Array.isArray(data.results)) {
          combinedResults.push(...data.results);
        }

        analysedTotal += data.emails_analysed ?? batch.length;
        highRiskTotal += data.summary?.high_risk ?? 0;
        mediumRiskTotal += data.summary?.medium_risk ?? 0;
        lowRiskTotal += data.summary?.low_risk ?? 0;
      }

      setFloodingThreats(mapPOC6Results(combinedResults));
      setEmailsAnalysed(analysedTotal);
      setHighRisk(highRiskTotal);
      setMediumRisk(mediumRiskTotal);
      setLowRisk(lowRiskTotal);

      setScanMessage(
        `POC6 completed successfully. ${analysedTotal} emails analysed across ${totalBatches} batch(es).`
      );    } catch (error) {
      const message =
        error instanceof Error ? error.message : "Unknown POC6 error.";

      setScanError(message);
      setScanMessage("POC6 scan could not be completed.");

      console.error("SmartMail POC6 integration error:", error);
    } finally {
      scanInProgressRef.current = false;
      setScanLoading(false);
    }
  }, []);

  useEffect(() => {
    void runPOC6Scan();
  }, [runPOC6Scan]);

  useEffect(() => {
    try {
      window.localStorage.setItem(
        SMARTMAIL_THREAT_QUEUE_KEY,
        JSON.stringify(threats)
      );

      window.dispatchEvent(new Event("smartmail-threat-queue-updated"));
    } catch (error) {
      console.error("Could not publish SmartMail Threat Queue:", error);
    }
  }, [threats]);

  const phishingCount = demoThreats.length;
  const floodingCount = floodingThreats.length;

  const filteredThreats = threats.filter((threat) => {
    const matchesFilter = filter === "ALL" || threat.type === filter;

    const matchesRiskLevel =
      selectedRiskLevel === null ||
      (
        threat.type === "FLOODING" &&
        String(threat.riskLevel || "").trim().toUpperCase() === selectedRiskLevel
      );

    const text = searchText.trim().toLowerCase();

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

  const riskOrder: Record<string, number> = {
    HIGH: 0,
    MEDIUM: 1,
    LOW: 2,
  };

  const queueDisplayThreats = [...filteredThreats].sort((a, b) => {
    if (a.type === "FLOODING" && b.type === "FLOODING") {
      return (riskOrder[a.riskLevel || ""] ?? 3) -
             (riskOrder[b.riskLevel || ""] ?? 3);
    }
    if (a.type === "FLOODING") return -1;
    if (b.type === "FLOODING") return 1;
    return 0;
  });

  const getThreatColor = (type: Threat["type"]) => {
    if (type === "PHISHING") return "#df4545";
    if (type === "FLOODING") return "#8a4de8";
    return "#c47b18";
  };

  const getThreatBackground = (type: Threat["type"]) => {
    if (type === "PHISHING") return "#fff0f0";
    if (type === "FLOODING") return "#f3edff";
    return "#fff5e8";
  };

  return (
    <div className="spam-phishing-page">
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
            <p style={{ color: "#778197", margin: 0 }}>
              AI-powered email security and threat detection
            </p>
          </div>

          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <button
              type="button"
              onClick={() => void runPOC6Scan()}
              disabled={scanLoading}
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                border: 0,
                background: scanLoading ? "#929bbd" : "#4d5fe5",
                color: "#fff",
                borderRadius: 10,
                padding: "11px 15px",
                cursor: scanLoading ? "wait" : "pointer",
                fontWeight: 700,
              }}
            >
              <RefreshCw size={16} />
              {scanLoading ? "Scanning..." : "Run POC6 Scan"}
            </button>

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

        <div
          className={`sp-scan-banner${scanError ? " has-error" : ""}`}
          style={{
            marginTop: 18,
            padding: 14,
            borderRadius: 10,
            background: scanError ? "#fff1f1" : "#f0f4ff",
            border: `1px solid ${scanError ? "#ffd0d0" : "#dce4ff"}`,
            color: scanError ? "#b4232d" : "#4655ad",
            fontSize: 12,
            lineHeight: 1.6,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Activity size={17} />
            <strong>POC6 ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â Email Flooding Detection</strong>
          </div>
          <p style={{ margin: "6px 0 0" }}>{scanError || scanMessage}</p>
          <p style={{ margin: "4px 0 0" }}>
            Report-only detection. No emails are moved, deleted, or sent.
          </p>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))",
            gap: 18,
            marginTop: 22,
          }}
        >
          <div
            className="sp-stat-card"
            style={{
              background: "#fff",
              border: "1px solid #e9ebf2",
              borderRadius: 15,
              padding: 22,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span style={{ color: "#727c91", fontSize: 14 }}>
                Phishing examples
              </span>
              <ShieldAlert color="#e34d59" size={22} />
            </div>
            <div style={{ fontSize: 32, fontWeight: 800, marginTop: 14 }}>
              {phishingCount}
            </div>
            <span style={{ fontSize: 12, color: "#e34d59" }}>
              Demonstration examples
            </span>
          </div>

          <div
            className="sp-stat-card"
            style={{
              background: "#fff",
              border: "1px solid #e9ebf2",
              borderRadius: 15,
              padding: 22,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span style={{ color: "#727c91", fontSize: 14 }}>
                Flooding alerts
              </span>
              <Ban color="#8a4de8" size={22} />
            </div>
            <div style={{ fontSize: 32, fontWeight: 800, marginTop: 14 }}>
              {floodingCount}
            </div>
            <span style={{ fontSize: 12, color: "#8a4de8" }}>
              Medium and high risk POC6 results
            </span>
          </div>

          <div
            className="sp-stat-card"
            style={{
              background: "#fff",
              border: "1px solid #e9ebf2",
              borderRadius: 15,
              padding: 22,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span style={{ color: "#727c91", fontSize: 14 }}>
                Emails analysed
              </span>
              <Mail color="#5264dc" size={22} />
            </div>
            <div style={{ fontSize: 32, fontWeight: 800, marginTop: 14 }}>
              {emailsAnalysed}
            </div>
            <span style={{ fontSize: 12, color: "#68738a" }}>
              Gmail records processed
            </span>
          </div>
        </div>

        <section
          className="sp-section"
          style={{
            background: "#fff",
            border: "1px solid #e9ebf2",
            borderRadius: 15,
            marginTop: 22,
            padding: 20,
          }}
        >
          <h2 style={{ fontSize: 17, margin: "0 0 14px" }}>
            POC6 Scan Summary
          </h2>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))",
              gap: 12,
            }}
          >
            <div
              className="sp-risk-high"
              role="button"
              tabIndex={0}
              onClick={() => { setFilter("FLOODING"); setSelectedRiskLevel("HIGH"); } }
              onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); setFilter("FLOODING"); setSelectedRiskLevel("HIGH"); } } }
              style={{ cursor: "pointer", background: "#fff0f0", borderRadius: 10, padding: 14 }}
            >
              <div style={{ fontSize: 12, color: "#b4232d" }}>High risk</div>
              <strong style={{ fontSize: 25, color: "#b4232d" }}>
                {highRisk}
              </strong>
            </div>

            <div
              className="sp-risk-medium"
              role="button"
              tabIndex={0}
              onClick={() => { setFilter("FLOODING"); setSelectedRiskLevel("MEDIUM"); } }
              onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); setFilter("FLOODING"); setSelectedRiskLevel("MEDIUM"); } } }
              style={{ cursor: "pointer", background: "#fff6e8", borderRadius: 10, padding: 14 }}
            >
              <div style={{ fontSize: 12, color: "#a66b1b" }}>
                Medium risk
              </div>
              <strong style={{ fontSize: 25, color: "#a66b1b" }}>
                {mediumRisk}
              </strong>
            </div>

            <div
              className="sp-risk-low"
              role="button"
              tabIndex={0}
              onClick={() => { setFilter("FLOODING"); setSelectedRiskLevel("LOW"); } }
              onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); setFilter("FLOODING"); setSelectedRiskLevel("LOW"); } } }
              style={{ cursor: "pointer", background: "#effaf4", borderRadius: 10, padding: 14 }}
            >
              <div style={{ fontSize: 12, color: "#23834e" }}>Low risk</div>
              <strong style={{ fontSize: 25, color: "#23834e" }}>
                {lowRisk}
              </strong>
            </div>
          </div>
        </section>

        <section
          className="sp-section"
          style={{
            background: "#fff",
            border: "1px solid #e9ebf2",
            borderRadius: 15,
            marginTop: 18,
            padding: 22,
          }}
        >
          <h2 style={{ fontSize: 17, margin: "0 0 6px" }}>
            Email Flooding ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â Risk Level Chart
          </h2>

          <p
            className="sp-section-subtitle"
            style={{ color: "#7b8498", fontSize: 12, margin: "0 0 20px" }}
          >
            Actual risk-level counts from the latest POC6 scan
          </p>

          {(() => {
            const chartData = [
              { label: "High Risk", value: highRisk, color: "#e34d59" },
              { label: "Medium Risk", value: mediumRisk, color: "#e5a23b" },
              { label: "Low Risk", value: lowRisk, color: "#35a66f" },
            ];

            const maximum = Math.max(highRisk, mediumRisk, lowRisk, 1);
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
                  aria-label={`POC6 risk level bar graph. High risk: ${highRisk}, Medium risk: ${mediumRisk}, Low risk: ${lowRisk}.`}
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
                          fill={item.color}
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
                          fill={item.color}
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
            Chart values update automatically after a successful POC6 scan.
          </p>
        </section>

        <section
          className="sp-section"
          style={{
            background: "#fff",
            border: "1px solid #e9ebf2",
            borderRadius: 15,
            marginTop: 28,
            overflow: "hidden",
          }}
        >
          <div
            className="sp-queue-header"
            style={{
              padding: 22,
              borderBottom: "1px solid #edf0f5",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 14,
              flexWrap: "wrap",
            }}
          >
            <div>
              <h2 style={{ fontSize: 18, margin: "0 0 5px" }}>
                Threat Queue
              </h2>
              <p
                className="sp-threat-subtitle"
                style={{ color: "#7b8498", fontSize: 12, margin: 0 }}
              >
                Review suspicious and unwanted messages
              </p>
            </div>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                flexWrap: "wrap",
              }}
            >
              <div
                className="sp-search-box"
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  border: "1px solid #e5e8f0",
                  borderRadius: 9,
                  padding: "8px 10px",
                }}
              >
                <Search size={16} color="#7b8498" />
                <input
                  className="sp-search-input"
                  aria-label="Search threats"
                  placeholder="Search threats..."
                  value={searchText}
                  onChange={(event) => setSearchText(event.target.value)}
                  style={{
                    width: 145,
                    border: 0,
                    outline: "none",
                    fontSize: 12,
                  }}
                />
              </div>

              <select
                className="sp-filter-select"
                aria-label="Filter threats"
                value={filter}
                onChange={(event) => {
                  setFilter(
                    event.target.value as
                      | "ALL" | "PHISHING" | "REVIEW" | "SPAM" | "FLOODING"
                  );
                  setSelectedRiskLevel(null);
                }}
                style={{
                  border: "1px solid #e5e8f0",
                  borderRadius: 9,
                  padding: 9,
                  background: "#fff",
                  cursor: "pointer",
                }}
              >
                <option value="ALL">All threats</option>
                <option value="PHISHING">Phishing examples</option>
                <option value="REVIEW">Review required</option>
                <option value="SPAM">Spam</option>
                <option value="FLOODING">Email flooding</option>
              </select>
            </div>
          </div>

          {filteredThreats.length === 0 ? (
            <div
              className="sp-empty-state"
              style={{
                textAlign: "center",
                padding: 35,
                color: "#7b8498",
              }}
            >
              No matching threats found.
            </div>
          ) : (
            queueDisplayThreats.map((threat, index) => (
              <div key={threat.id}>
                {threat.type === "FLOODING" &&
                  (
                    index === 0 ||
                    queueDisplayThreats[index - 1]?.type !== "FLOODING" ||
                    queueDisplayThreats[index - 1]?.riskLevel !== threat.riskLevel
                  ) && (
                    <div style={{
                      padding: "13px 22px",
                      background: "#f7f8fc",
                      borderBottom: "1px solid #edf0f5",
                      fontSize: 12,
                      fontWeight: 800,
                      letterSpacing: "0.7px",
                      color:
                        threat.riskLevel === "HIGH" ? "#b42318" :
                        threat.riskLevel === "MEDIUM" ? "#a15c00" :
                        "#187443"
                    }}>
                      {threat.riskLevel} RISK EMAILS
                    </div>
                  )}
              <div
                className="sp-threat-row"
                style={{
                  padding: "19px 22px",
                  borderBottom: "1px solid #edf0f5",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 16,
                  flexWrap: "wrap",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 14,
                    minWidth: 0,
                    flex: 1,
                  }}
                >
                  <div
                    className={
                      threat.type === "PHISHING"
                        ? "sp-threat-icon-phishing"
                        : threat.type === "FLOODING"
                          ? "sp-threat-icon-flooding"
                          : "sp-threat-icon-spam"
                    }
                    style={{
                      width: 42,
                      height: 42,
                      flexShrink: 0,
                      borderRadius: 12,
                      display: "grid",
                      placeItems: "center",
                      background: getThreatBackground(threat.type),
                      color: getThreatColor(threat.type),
                    }}
                  >
                    {threat.type === "PHISHING" ? (
                      <ShieldAlert size={21} />
                    ) : threat.type === "FLOODING" ? (
                      <Activity size={21} />
                    ) : (
                      <Mail size={21} />
                    )}
                  </div>

                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        display: "flex",
                        gap: 9,
                        alignItems: "center",
                        flexWrap: "wrap",
                      }}
                    >
                      <strong style={{ fontSize: 14 }}>
                        {threat.sender}
                      </strong>

                      <span
                        className={
                          threat.type === "PHISHING"
                            ? "sp-threat-type-phishing"
                            : threat.type === "FLOODING"
                              ? "sp-threat-type-flooding"
                              : "sp-threat-type-spam"
                        }
                        style={{
                          fontSize: 10,
                          fontWeight: 800,
                          borderRadius: 5,
                          padding: "4px 6px",
                          background: getThreatBackground(threat.type),
                          color: getThreatColor(threat.type),
                        }}
                      >
                        {threat.type}
                      </span>

                      {threat.isDemo && (
                        <span
                          className="sp-demo-tag"
                          style={{
                            fontSize: 9,
                            color: "#667085",
                            background: "#f0f1f5",
                            padding: "3px 6px",
                            borderRadius: 5,
                          }}
                        >
                          DEMO
                        </span>
                      )}

                      {threat.type === "FLOODING" && threat.riskLevel && (
                        <span
                          style={{
                            fontSize: 10,
                            fontWeight: 700,
                            padding: "4px 8px",
                            borderRadius: 5,
                            background:
                              threat.riskLevel === "HIGH" ? "#fee4e2" :
                              threat.riskLevel === "MEDIUM" ? "#fff1d6" : "#dcfce7",
                            color:
                              threat.riskLevel === "HIGH" ? "#b42318" :
                              threat.riskLevel === "MEDIUM" ? "#a15c00" : "#187443",
                          }}
                        >
                          {threat.riskLevel} RISK
                        </span>
                      )}

                      {threat.riskScore !== undefined && (
                        <span
                          className="sp-risk-score-tag"
                          style={{
                            fontSize: 10,
                            color: "#7046d9",
                            background: "#f3edff",
                            padding: "3px 6px",
                            borderRadius: 5,
                          }}
                        >
                          Risk score: {threat.riskScore}
                        </span>
                      )}
                    </div>

                    <p
                      style={{
                        fontSize: 13,
                        margin: "6px 0",
                        overflowWrap: "anywhere",
                      }}
                    >
                      {threat.subject}
                    </p>

                    <span
                      className="sp-threat-category"
                      style={{ fontSize: 11, color: "#7b8498" }}
                    >
                      {threat.category}
                      {threat.timestamp
                        ? ` ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ ${new Date(threat.timestamp).toLocaleString()}`
                        : ""}
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  className="sp-review-button"
                  onClick={() => setSelectedThreat(threat)}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 7,
                    border: "1px solid #dfe4ff",
                    color: "#4c5ee1",
                    background: "#f7f8ff",
                    borderRadius: 9,
                    padding: "9px 13px",
                    cursor: "pointer",
                    fontWeight: 700,
                  }}
                >
                  Review <ChevronRight size={15} />
                </button>

                {!threat.isDemo && threat.emailId &&
                  ["SPAM", "PHISHING", "REVIEW"].includes(threat.type) && (
                    <button
                      type="button"
                      onClick={() => {
                        setFeedbackThreat(threat);
                        setFeedbackType("HELPFUL");
                        setFeedbackComment("");
                        setFeedbackError("");
                        setFeedbackMessage("");
                      }}
                      style={{
                        border: "1px solid #dfe4ff",
                        color: "#7046d9",
                        background: "#f7f3ff",
                        borderRadius: 9,
                        padding: "9px 13px",
                        cursor: "pointer",
                        fontWeight: 700,
                      }}
                    >
                      Feedback
                    </button>
                  )}
              </div>
              </div>
            ))
          )}
        </section>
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
            className="sp-modal"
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
            <h2 id="feedback-title">Share your feedback</h2>
            <p>Was this {feedbackThreat.type} classification helpful?</p>

            <label style={{ display: "block", marginBottom: 10 }}>
              <input
                type="radio"
                checked={feedbackType === "HELPFUL"}
                onChange={() => setFeedbackType("HELPFUL")}
              /> Helpful
            </label>

            <label style={{ display: "block", marginBottom: 12 }}>
              <input
                type="radio"
                checked={feedbackType === "NOT_HELPFUL"}
                onChange={() => setFeedbackType("NOT_HELPFUL")}
              /> Not helpful
            </label>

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
              <p style={{ color: "#23834e" }}>{feedbackMessage}</p>
            )}

            <div
              className="sp-feedback-actions"
              style={{
                display: "flex",
                gap: 12,
                marginTop: 22,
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
                Cancel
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
                  color: "#b4232d",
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
                POC6 is reporting a possible email-flooding pattern. This is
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
