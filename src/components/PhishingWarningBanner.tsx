import { AlertTriangle } from "lucide-react";
import {
  describePoc3Rule,
  type PhishingExplanation,
  type PhishingExplanationRecoveryStatus,
} from "../utils/phishingExplanation";

type Props = {
  explanation?: PhishingExplanation;
  recoveryStatus?: PhishingExplanationRecoveryStatus;
};

export default function PhishingWarningBanner({ explanation, recoveryStatus }: Props) {
  const statusText = recoveryStatus?.kind === "classification_changed"
    ? `Fresh combined analysis returned ${recoveryStatus.latestClassification}. No phishing reason was returned, so the cached Phishing folder is shown as awaiting synchronization.`
    : recoveryStatus?.kind === "unavailable"
        ? "A current explanation could not be recovered. The existing classification was left unchanged."
      : null;

  return (
    <div
      role="status"
      style={{
        display: "flex",
        alignItems: "flex-start",
        gap: "10px",
        width: "100%",
        boxSizing: "border-box",
        padding: "13px 16px",
        margin: "14px 0",
        border: "1px solid #fca5a5",
        borderRadius: "10px",
        background: "#fef2f2",
        color: "#991b1b",
        fontSize: "14px",
        fontWeight: 600,
      }}
    >
      <AlertTriangle size={19} style={{ flex: "0 0 auto", marginTop: 1 }} />
      <div>
        <div>{statusText ?? explanation?.routingExplanation ?? "The combined security routing explanation is not available in this cache yet."}</div>
        {explanation?.poc3RuleIds.length ? (
          <ul style={{ margin: "7px 0 0", paddingLeft: "20px", fontSize: "13px", fontWeight: 500 }}>
            {explanation.poc3RuleIds.map((ruleId) => <li key={ruleId}>{describePoc3Rule(ruleId)}</li>)}
          </ul>
        ) : null}
      </div>
    </div>
  );
}
