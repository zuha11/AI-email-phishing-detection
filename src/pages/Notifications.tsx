import { useEffect, useMemo, useState } from "react";
import { API_BASE } from "../api";
import {
  AlertTriangle,
  ShieldAlert,
  Ban,
  Bell,
  ClipboardCheck,
  Mail,
} from "lucide-react";

type NotificationEmail = {
  id: string;
  sender: string;
  address: string;
  subject: string;
  preview: string;
  body?: string;
  time: string;
  status: "Safe" | "Spam" | "Unclassified";
  phishingStatus?: "Phishing" | "Legitimate" | "Review" | "Unclassified";
  poc3Decision?: "Phishing" | "Legitimate" | "Review" | "Unclassified";
  reviewRequired?: boolean;
  reviewReasons?: string[];
  unread?: boolean;
};

type NotificationItem = {
  id: string;
  email: NotificationEmail;
  title: string;
  description: string;
  priority: "High" | "Medium" | "Low";
  kind: "phishing" | "review" | "spam" | "flooding";
};

type Props = {
  emails: NotificationEmail[];
  userId: string;
  isDarkMode: boolean;
  isLoading: boolean;
  error: string;
  onOpenEmail: (email: NotificationEmail) => void;
  onUnreadCountChange?: (count: number) => void;
};

export default function Notifications({
  emails,
  userId,
  isDarkMode,
  isLoading,
  error,
  onOpenEmail,
  onUnreadCountChange,
}: Props) {
  const [filter, setFilter] = useState<"All" | "Unread">("All");
  const [readIds, setReadIds] = useState<string[]>([]);
  const [floodingResults, setFloodingResults] = useState<NotificationItem[]>([]);
  const [floodingError, setFloodingError] = useState("");

  const storageKey = `smartmail_notification_reads_user_${userId}`;

  useEffect(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      const parsed: unknown = saved ? JSON.parse(saved) : [];

      setReadIds(
        Array.isArray(parsed) ? parsed.map(String) : []
      );
    } catch (err) {
      console.error("Could not load notification read status:", err);
      setReadIds([]);
    }
  }, [storageKey]);


  // POC6: check the current inbox for HIGH and MEDIUM flooding alerts.
  useEffect(() => {
    let cancelled = false;

    const runPOC6 = async () => {
      if (!userId || emails.length === 0) {
        setFloodingResults([]);
        setFloodingError("");
        return;
      }

      try {
        setFloodingError("");

        const validEmails = emails.flatMap((email) => {
          const parsed = new Date(email.time);
          if (!email.sender || Number.isNaN(parsed.getTime())) return [];

          return [{
            id: String(email.id),
            sender: email.sender,
            subject: email.subject || "",
            body: email.body || email.preview || "",
            timestamp: parsed.toISOString(),
          }];
        });

        const results: NotificationItem[] = [];

        for (let start = 0; start < validEmails.length; start += 500) {
          const batch = validEmails.slice(start, start + 500);

          const response = await fetch(`${API_BASE}/api/poc6/detect`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ emails: batch }),
          });

          const data = await response.json();

          if (!response.ok || data.success === false) {
            throw new Error(
              data.error || data.message || `POC6 request failed (${response.status})`
            );
          }

          if (!Array.isArray(data.results)) continue;

          for (const result of data.results) {
            const risk = String(result.risk_level || "").toUpperCase();
            if (risk !== "HIGH" && risk !== "MEDIUM") continue;

            const emailId = String(result.id ?? "");
            const originalEmail = emails.find(
              (email) => String(email.id) === emailId
            );

            if (!originalEmail) continue;

            const reasons = Array.isArray(result.reasons)
              ? result.reasons.join(" ? ")
              : String(result.reasons || "Repeated email activity detected.");

            results.push({
              id: `${emailId}:flooding`,
              email: originalEmail,
              title: "Email flooding detected",
              description:
                `${result.classification || "Possible email flooding"} ? ` +
                `${reasons} Risk score: ${result.risk_score ?? "N/A"}/100.`,
              priority: risk === "HIGH" ? "High" : "Medium",
              kind: "flooding",
            });
          }
        }

        if (!cancelled) {
          setFloodingResults(results);
        }
      } catch (err) {
        if (!cancelled) {
          setFloodingError(
            err instanceof Error ? err.message : "POC6 flooding scan failed."
          );
          setFloodingResults([]);
        }
      }
    };

    void runPOC6();

    return () => {
      cancelled = true;
    };
  }, [emails, userId]);

  const notifications = useMemo<NotificationItem[]>(() => {
    return emails.flatMap((email) => {
      const items: NotificationItem[] = [];

      if (email.phishingStatus === "Phishing") {
        items.push({
          id: `${email.id}:phishing`,
          email,
          title: "Phishing email detected",
          description: `${email.sender} ΓÇö ${email.subject}`,
          priority: "High",
          kind: "phishing",
        });
      }

      if (email.phishingStatus === "Review") {
        items.push({
          id: `${email.id}:review`,
          email,
          title: "Suspicious email ΓÇö Review required",
          description:
            email.reviewReasons?.length
              ? email.reviewReasons.join(" ΓÇó ")
              : `${email.sender} ΓÇö ${email.subject}`,
          priority: "Medium",
          kind: "review",
        });
      }

      if (email.status === "Spam") {
        items.push({
          id: `${email.id}:spam`,
          email,
          title: "Spam detected",
          description: `${email.sender} ΓÇö ${email.subject}`,
          priority: "Low",
          kind: "spam",
        });
      }

      return items;
    }).concat(floodingResults);
  }, [emails, floodingResults]);

  const unreadNotifications = notifications.filter(
    (item) => !readIds.includes(item.id)
  );

  const visibleNotifications =
    filter === "Unread" ? unreadNotifications : notifications;

  useEffect(() => {
    onUnreadCountChange?.(unreadNotifications.length);
  }, [unreadNotifications.length, onUnreadCountChange]);

  const saveReadIds = (nextIds: string[]) => {
    setReadIds(nextIds);

    try {
      localStorage.setItem(storageKey, JSON.stringify(nextIds));
    } catch (err) {
      console.error("Could not save notification read status:", err);
    }
  };

  const markRead = (id: string) => {
    if (readIds.includes(id)) return;
    saveReadIds([...readIds, id]);
  };

  const markAllRead = () => {
    saveReadIds([
      ...new Set([
        ...readIds,
        ...notifications.map((item) => item.id),
      ]),
    ]);
  };

  const dark = isDarkMode;
  const foreground = dark ? "#e5e7eb" : "#172033";
  const muted = dark ? "#9ca3af" : "#64748b";
  const surface = dark ? "#111827" : "#ffffff";
  const border = dark ? "#293449" : "#e2e8f0";

  return (
    <section
      style={{
        minHeight: "100%",
        padding: "28px",
        background: dark ? "#080d19" : "#f4f6fb",
        color: foreground,
      }}
    >
      <div style={{ maxWidth: "1100px", margin: "0 auto" }}>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "16px",
            marginBottom: "26px",
          }}
        >
          <div>
            <h1 style={{ margin: 0, fontSize: "28px" }}>
              Notifications
            </h1>
            <p style={{ color: muted, marginTop: "8px" }}>
              Security alerts and email detection activity
            </p>
          </div>

          <button
            type="button"
            onClick={markAllRead}
            disabled={unreadNotifications.length === 0}
            style={{
              padding: "11px 17px",
              border: "1px solid #7c3aed",
              borderRadius: "10px",
              background: "transparent",
              color: dark ? "#c4b5fd" : "#6d28d9",
              cursor: unreadNotifications.length ? "pointer" : "default",
              opacity: unreadNotifications.length ? 1 : 0.45,
              fontWeight: 600,
            }}
          >
            <ClipboardCheck
              size={15}
              style={{ display: "inline", marginRight: "7px" }}
            />
            Mark all as read
          </button>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "12px",
            marginBottom: "20px",
          }}
        >
          {(["All", "Unread"] as const).map((value) => (
            <button
              key={value}
              type="button"
              onClick={() => setFilter(value)}
              style={{
                padding: "9px 20px",
                borderRadius: "22px",
                border: `1px solid ${filter === value ? "#7c3aed" : border}`,
                background: filter === value ? "#7c3aed" : "transparent",
                color: filter === value ? "#fff" : foreground,
                cursor: "pointer",
                fontWeight: 600,
              }}
            >
              {value}
              {value === "Unread" && (
                <span style={{ marginLeft: "7px" }}>
                  ({unreadNotifications.length})
                </span>
              )}
            </button>
          ))}

          <span
            style={{
              marginLeft: "auto",
              color: muted,
              fontSize: "13px",
            }}
          >
            {notifications.length} alerts
          </span>
        </div>

        {isLoading && (
          <div style={{ padding: "35px", textAlign: "center" }}>
            Checking your email security alerts...
          </div>
        )}

        {error && (
          <p style={{ color: "#ef4444" }}>{error}</p>
        )}
        {floodingError && (
          <p style={{ color: "#f59e0b" }}>POC6 alert scan: {floodingError}</p>
        )}

        {!isLoading && !error && visibleNotifications.length === 0 && (
          <div
            style={{
              padding: "55px 20px",
              textAlign: "center",
              borderRadius: "16px",
              border: `1px solid ${border}`,
              background: surface,
            }}
          >
            {filter === "Unread" ? (
              <Bell size={34} color="#8b5cf6" />
            ) : (
              <ShieldAlert size={34} color="#8b5cf6" />
            )}
            <h3>
              {filter === "Unread"
                ? "You're all caught up!"
                : "No security alerts"}
            </h3>
            <p style={{ color: muted }}>
              {filter === "Unread"
                ? "You have no unread notifications."
                : "New phishing, review and spam alerts will appear here when detected."}
            </p>
          </div>
        )}

        {!isLoading &&
          !error &&
          visibleNotifications.map((item) => {
            const isRead = readIds.includes(item.id);
            const accent =
              item.priority === "High"
                ? "#ef4444"
                : item.priority === "Medium"
                  ? "#f59e0b"
                  : "#64748b";

            return (
              <article
                key={item.id}
                style={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: "15px",
                  padding: "19px",
                  marginBottom: "13px",
                  borderRadius: "15px",
                  border: `1px solid ${border}`,
                  background: surface,
                  opacity: isRead ? 0.72 : 1,
                }}
              >
                <div
                  style={{
                    width: "43px",
                    height: "43px",
                    flexShrink: 0,
                    display: "grid",
                    placeItems: "center",
                    borderRadius: "12px",
                    color: accent,
                    background: `${accent}18`,
                  }}
                >
                  {item.kind === "phishing" ? (
                    <ShieldAlert size={21} />
                  ) : item.kind === "review" ? (
                    <AlertTriangle size={21} />
                  ) : item.kind === "flooding" ? (
                    <AlertTriangle size={21} />
                  ) : (
                    <Ban size={21} />
                  )}
                </div>

                <div style={{ flex: 1, minWidth: 0 }}>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: "9px",
                    }}
                  >
                    <strong>{item.title}</strong>
                    {!isRead && (
                      <span
                        style={{
                          width: "7px",
                          height: "7px",
                          borderRadius: "50%",
                          background: "#8b5cf6",
                        }}
                      />
                    )}
                  </div>

                  <p
                    style={{
                      margin: "7px 0 12px",
                      color: muted,
                      fontSize: "13px",
                      lineHeight: 1.6,
                      overflowWrap: "anywhere",
                    }}
                  >
                    {item.description}
                  </p>

                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: "12px",
                    }}
                  >
                    <span
                      style={{
                        padding: "4px 10px",
                        borderRadius: "20px",
                        background: `${accent}18`,
                        color: accent,
                        fontSize: "11px",
                        fontWeight: 700,
                      }}
                    >
                      {item.priority} priority
                    </span>

                    <span style={{ color: muted, fontSize: "12px" }}>
                      {item.email.time || "Recently detected"}
                    </span>
                  </div>
                </div>

                <div
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    gap: "9px",
                    alignItems: "flex-end",
                    flexShrink: 0,
                  }}
                >
                  <button
                    type="button"
                    onClick={() => {
                      markRead(item.id);
                      onOpenEmail(item.email);
                    }}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "6px",
                      border: "none",
                      borderRadius: "8px",
                      padding: "8px 11px",
                      background: "#7c3aed",
                      color: "#fff",
                      cursor: "pointer",
                      fontSize: "12px",
                      fontWeight: 600,
                    }}
                  >
                    <Mail size={13} />
                    Open email
                  </button>

                  <button
                    type="button"
                    onClick={() => markRead(item.id)}
                    disabled={isRead}
                    style={{
                      border: "none",
                      background: "transparent",
                      color: dark ? "#c4b5fd" : "#6d28d9",
                      cursor: isRead ? "default" : "pointer",
                      fontSize: "11px",
                      opacity: isRead ? 0.45 : 1,
                    }}
                  >
                    {isRead ? "Read" : "Mark as read"}
                  </button>
                </div>
              </article>
            );
          })}
      </div>
    </section>
  );
}
