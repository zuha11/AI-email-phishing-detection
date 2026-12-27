import { API_BASE } from "../api";
import PhishingWarningBanner from "../components/PhishingWarningBanner";
import type { PhishingExplanation, PhishingExplanationRecoveryStatus } from "../utils/phishingExplanation";
import { isActivePhishingEmail, type InboxOverrideValidationStatus } from "../utils/poc8DashboardHydration";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Search,
  RefreshCw,
  Star,
  Mail,
  ChevronLeft,
  X,
  Trash2,
  Inbox as InboxIcon,
  FileText,
  RotateCcw,
  SlidersHorizontal,
  ShieldCheck,
  AlertTriangle,
  Plus,
  Send,
  Save,
  LoaderCircle,
} from "lucide-react";

type SecurityStatus = "Safe" | "Spam" | "Unclassified";
type MailFolder = "Inbox" | "Starred" | "Drafts" | "Bin";
type EmailFilter = "All" | "Spam" | "Phishing" | "Unclassified";

export type InboxEmail = {
  id: string;
  sender: string;
  address: string;
  subject: string;
  preview: string;
  time: string;
  status: SecurityStatus;
  classification?: "Safe" | "Spam" | "Phishing" | "Review" | "Pending";
  phishingStatus?: "Phishing" | "Legitimate" | "Review" | "Unclassified";
  reviewRequired?: boolean;
  userInboxOverride?: boolean;
  phishingExplanation?: PhishingExplanation;
  phishingExplanationRecoveryStatus?: PhishingExplanationRecoveryStatus;
  body?: string;
  unread?: boolean;
};

type Draft = {
  id: string;
  recipient: string;
  subject: string;
  body: string;
  updated_at: string;
};

const DRAFT_CACHE_TTL_MS = 30_000;
const draftsByUser = new Map<string, { drafts: Draft[]; updatedAt: number }>();

type InboxProps = {
  userId?: string;
  emails: InboxEmail[];
  loading: boolean;
  error: string;
  onRefresh: () => Promise<void>;
  onOpenEmail: (email: InboxEmail) => Promise<InboxEmail>;
  overrideValidationStatus: InboxOverrideValidationStatus;
};


const STARRED_KEY = "smartmail_starred_ids";
const TRASH_KEY = "smartmail_trashed_ids";

function readIds(key: string): string[] {
  try {
    const value = JSON.parse(localStorage.getItem(key) || "[]");
    return Array.isArray(value) ? value.map(String) : [];
  } catch {
    return [];
  }
}

export default function Inbox({
  userId,
  emails,
  loading,
  error,
  onOpenEmail,
  overrideValidationStatus,
}: InboxProps) {
  const [folder, setFolder] = useState<MailFolder>("Inbox");
  const [emailFilter, setEmailFilter] = useState<EmailFilter>("All");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<InboxEmail | null>(null);
  const [composeOpen, setComposeOpen] = useState(false);
  const [starred, setStarred] = useState<string[]>(() => readIds(STARRED_KEY));
  const [trashed, setTrashed] = useState<string[]>(() => readIds(TRASH_KEY));
  const [filterOpen, setFilterOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);

  const [drafts, setDrafts] = useState<Draft[]>(() => userId ? draftsByUser.get(userId)?.drafts ?? [] : []);
  const [draftsLoading, setDraftsLoading] = useState(false);
  const [draftId, setDraftId] = useState<string | null>(null);
  const [recipient, setRecipient] = useState("");
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [composeBusy, setComposeBusy] = useState(false);
  const [composeMessage, setComposeMessage] = useState("");
  const [composeError, setComposeError] = useState("");

  const loadDrafts = useCallback(async (forceRefresh = false) => {
    const cached = userId ? draftsByUser.get(userId) : undefined;
    const cacheIsFresh = Boolean(
      cached && Date.now() - cached.updatedAt < DRAFT_CACHE_TTL_MS
    );

    if (cached) setDrafts(cached.drafts);
    if (!forceRefresh && cacheIsFresh) return;
    if (!cached) setDraftsLoading(true);

    try {
      const response = await fetch(`${API_BASE}/api/mail/drafts`, {
        method: "GET",
        credentials: "include",
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.message || "Could not load drafts.");
      }

      const nextDrafts = Array.isArray(data.drafts) ? data.drafts : [];
      setDrafts(nextDrafts);
      if (userId) draftsByUser.set(userId, { drafts: nextDrafts, updatedAt: Date.now() });
    } catch (err) {
      console.error("Draft loading failed:", err);
    } finally {
      setDraftsLoading(false);
    }
  }, [userId]);

  useEffect(() => {
    const timer = window.setTimeout(() => { void loadDrafts(); }, 0);
    return () => window.clearTimeout(timer);
  }, [loadDrafts]);

  useEffect(() => {
    const updateStars = () => setStarred(readIds(STARRED_KEY));
    const updateTrash = () => setTrashed(readIds(TRASH_KEY));

    window.addEventListener("storage", updateStars);
    window.addEventListener("smartmail-starred-updated", updateStars);
    window.addEventListener("smartmail-trash-updated", updateTrash);

    return () => {
      window.removeEventListener("storage", updateStars);
      window.removeEventListener("smartmail-starred-updated", updateStars);
      window.removeEventListener("smartmail-trash-updated", updateTrash);
    };
  }, []);

  const openEmail = async (email: InboxEmail) => {
    setSelected(email);
    setDetailLoading(true);

    try {
      const updated = await onOpenEmail(email);
      setSelected(updated);
    } catch (err) {
      console.error("Unable to open email:", err);
    } finally {
      setDetailLoading(false);
    }
  };

  const toggleStar = (id: string) => {
    const next = starred.includes(id)
      ? starred.filter((item) => item !== id)
      : [...starred, id];

    setStarred(next);
    localStorage.setItem(STARRED_KEY, JSON.stringify(next));
    window.dispatchEvent(new Event("smartmail-starred-updated"));
  };

  const moveToBin = (id: string) => {
    const next = [...new Set([...trashed, id])];
    setTrashed(next);
    localStorage.setItem(TRASH_KEY, JSON.stringify(next));
    window.dispatchEvent(new Event("smartmail-trash-updated"));
    setSelected((current) => current?.id === id ? null : current);
  };

  const restore = (id: string) => {
    const next = trashed.filter((item) => item !== id);
    setTrashed(next);
    localStorage.setItem(TRASH_KEY, JSON.stringify(next));
    window.dispatchEvent(new Event("smartmail-trash-updated"));
  };

  const startCompose = () => {
    setDraftId(null);
    setRecipient("");
    setSubject("");
    setBody("");
    setComposeError("");
    setComposeMessage("");
    setComposeOpen(true);
  };

  const editDraft = (draft: Draft) => {
    setDraftId(draft.id);
    setRecipient(draft.recipient);
    setSubject(draft.subject);
    setBody(draft.body);
    setComposeError("");
    setComposeMessage("");
    setComposeOpen(true);
  };

  const closeCompose = () => {
    if (composeBusy) return;
    setComposeOpen(false);
    setComposeError("");
    setComposeMessage("");
  };

  const saveDraft = async () => {
    if (!recipient.trim() && !subject.trim() && !body.trim()) {
      setComposeError("Enter something before saving your draft.");
      return;
    }

    setComposeBusy(true);
    setComposeError("");
    setComposeMessage("");

    try {
      const response = await fetch(`${API_BASE}/api/mail/drafts`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          id: draftId,
          recipient,
          subject,
          body,
        }),
      });

      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || "Could not save draft.");
      }

      await loadDrafts(true);
      setComposeMessage("Draft saved successfully.");
      setDraftId(data.draft.id);
      setFolder("Drafts");
      setComposeOpen(false);
    } catch (err) {
      setComposeError(
        err instanceof Error ? err.message : "Could not save draft."
      );
    } finally {
      setComposeBusy(false);
    }
  };

  const sendEmail = async () => {
    if (!recipient.trim()) {
      setComposeError("Please enter a recipient email address.");
      return;
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipient.trim())) {
      setComposeError("Please enter a valid email address.");
      return;
    }

    setComposeBusy(true);
    setComposeError("");
    setComposeMessage("");

    try {
      const response = await fetch(`${API_BASE}/api/mail/send`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recipient: recipient.trim(),
          subject,
          body,
          draft_id: draftId,
        }),
      });

      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || "Email could not be sent.");
      }

      await loadDrafts(true);
      setComposeMessage("Email sent successfully through Gmail.");
      setComposeOpen(false);
      setDraftId(null);
      setRecipient("");
      setSubject("");
      setBody("");
    } catch (err) {
      setComposeError(
        err instanceof Error ? err.message : "Email could not be sent."
      );
    } finally {
      setComposeBusy(false);
    }
  };

  const deleteDraft = async (id: string) => {
    try {
      const response = await fetch(
        `${API_BASE}/api/mail/drafts/${encodeURIComponent(id)}`,
        {
          method: "DELETE",
          credentials: "include",
        }
      );

      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || "Could not delete draft.");
      }

      await loadDrafts(true);
    } catch (err) {
      console.error("Draft deletion failed:", err);
    }
  };

  const draftEmails: InboxEmail[] = drafts.map((draft) => ({
    id: draft.id,
    sender: "Draft",
    address: draft.recipient || "No recipient",
    subject: draft.subject || "(No subject)",
    preview: draft.body.slice(0, 140),
    time: draft.updated_at
      ? new Date(draft.updated_at).toLocaleString()
      : "",
    status: "Unclassified",
    body: draft.body,
  }));

  const folderEmails = useMemo(() => {
    if (folder === "Drafts") return draftEmails;

    if (folder === "Bin") {
      return emails.filter((email) => trashed.includes(email.id));
    }

    const active = emails.filter((email) => !trashed.includes(email.id));

    if (folder === "Starred") {
      return active.filter((email) => starred.includes(email.id));
    }

    return active;
  }, [emails, folder, starred, trashed, drafts]);

  const filteredEmails = useMemo(() => {
    if (emailFilter === "All" || folder !== "Inbox") {
      return folderEmails;
    }

    if (emailFilter === "Phishing") {
      return folderEmails.filter(isActivePhishingEmail);
    }

    return folderEmails.filter((email) => email.status === emailFilter);
  }, [folderEmails, emailFilter, folder]);

  const visibleEmails = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return filteredEmails;

    return filteredEmails.filter((email) =>
      `${email.sender} ${email.address} ${email.subject} ${email.preview}`
        .toLowerCase()
        .includes(query)
    );
  }, [filteredEmails, search]);

  const [selectedEmailIds, setSelectedEmailIds] = useState<string[]>([]);
  const [renderLimit, setRenderLimit] = useState(50);

  const allVisibleSelected =
    visibleEmails.length > 0 &&
    visibleEmails.every((email) => selectedEmailIds.includes(email.id));

  const toggleEmailSelection = (id: string) => {
    setSelectedEmailIds((current) =>
      current.includes(id)
        ? current.filter((item) => item !== id)
        : [...current, id]
    );
  };

  const toggleSelectAll = () => {
    setSelectedEmailIds((current) =>
      allVisibleSelected
        ? current.filter((id) => !visibleEmails.some((email) => email.id === id))
        : [...new Set([...current, ...visibleEmails.map((email) => email.id)])]
    );
  };

  const activeEmails = emails.filter((email) => !trashed.includes(email.id));

  const counts = {
    inbox: activeEmails.length,
    starred: activeEmails.filter((email) => starred.includes(email.id)).length,
    drafts: drafts.length,
    bin: emails.filter((email) => trashed.includes(email.id)).length,
  };

  if (selected) {
    const selectedStatus = selected.status;

    return (
      <section className="inbox-page">
        <div className="inbox-topbar">
          <div className="inbox-title-area">
            <button
              className="inbox-icon-btn"
              type="button"
              onClick={() => setSelected(null)}
            >
              <ChevronLeft size={19} />
            </button>
            <div>
              <h1>Email Details</h1>
              <p>View your email securely</p>
            </div>
          </div>
        </div>

        <div className="email-detail-card">
          <div className="email-detail-header">
            <div className="detail-avatar">
              {selected.sender.charAt(0).toUpperCase()}
            </div>
            <div className="detail-sender">
              <h2>{selected.sender}</h2>
              <span>{selected.address}</span>
            </div>
            <span>{selected.time}</span>
          </div>

          <div className="email-detail-content">
            <h2>{selected.subject}</h2>
            <span className={`inbox-status ${selectedStatus.toLowerCase()}`}>
              {selectedStatus}
            </span>
            {selected.classification === "Phishing" && (
              <>
                {selected.userInboxOverride && <p role="status">Moved to Inbox by user</p>}
                <PhishingWarningBanner
                  explanation={selected.phishingExplanation}
                  recoveryStatus={selected.phishingExplanationRecoveryStatus}
                />
              </>
            )}
            <div className="detail-divider" />

            {detailLoading ? (
              <p>Loading email details...</p>
            ) : (
              <div className="detail-body">
                {selected.body || selected.preview || "No email content available."}
              </div>
            )}

            <div className="detail-divider" />

            <div className="inbox-actions">
          {folder !== "Drafts" && visibleEmails.length > 0 && (
            <button type="button" className="filter-btn" onClick={toggleSelectAll}>
              {allVisibleSelected ? "Deselect All" : "Select All"}
            </button>
          )}
              <button
                className="filter-btn"
                type="button"
                onClick={() => toggleStar(selected.id)}
              >
                <Star size={16} />
                {starred.includes(selected.id) ? "Unstar" : "Star"}
              </button>

              <button
                className="filter-btn"
                type="button"
                onClick={() => moveToBin(selected.id)}
              >
                <Trash2 size={16} />
                Move to Bin
              </button>

              <button
                className="filter-btn"
                type="button"
                onClick={() => setSelected(null)}
              >
                Back
              </button>
            </div>
          </div>
        </div>
      </section>
    );
  }

  if (composeOpen) {
    return (
      <section className="smartmail-compose-page">
        <div className="smartmail-compose-page-card">
          <div className="smartmail-compose-page-heading">
            <button
              type="button"
              className="inbox-icon-btn inbox-back-btn"
              onClick={closeCompose}
              disabled={composeBusy}
              aria-label="Back to inbox"
            >
              <ChevronLeft size={20} />
            </button>

            <div>
              <h1>{draftId ? "Edit Draft" : "New Message"}</h1>
              <p>Compose an email using your connected Gmail account</p>
            </div>
          </div>

          <div className="smartmail-compose-fields">
            <div className="smartmail-compose-field">
              <label htmlFor="compose-recipient">To</label>
              <input
                id="compose-recipient"
                type="email"
                placeholder="recipient@example.com"
                value={recipient}
                onChange={(event) => setRecipient(event.target.value)}
                disabled={composeBusy}
              />
            </div>

            <div className="smartmail-compose-field">
              <label htmlFor="compose-subject">Subject</label>
              <input
                id="compose-subject"
                type="text"
                placeholder="Email subject"
                value={subject}
                onChange={(event) => setSubject(event.target.value)}
                disabled={composeBusy}
              />
            </div>

            <div className="smartmail-compose-field">
              <label htmlFor="compose-body">Message</label>
              <textarea
                id="compose-body"
                placeholder="Write your message..."
                value={body}
                onChange={(event) => setBody(event.target.value)}
                rows={12}
                disabled={composeBusy}
              />
            </div>
          </div>

          {composeError && (
            <div className="smartmail-compose-error-box" role="alert">
              {composeError}
            </div>
          )}

          <div className="smartmail-compose-page-footer">
            <div className="smartmail-compose-page-actions">
              <button
                type="button"
                className="smartmail-compose-save"
                onClick={() => void saveDraft()}
                disabled={composeBusy}
              >
                {composeBusy ? (
                  <LoaderCircle size={16} className="smartmail-spinning" />
                ) : (
                  <Save size={16} />
                )}
                Save Draft
              </button>

              <button
                type="button"
                className="smartmail-compose-send"
                onClick={() => void sendEmail()}
                disabled={composeBusy}
              >
                {composeBusy ? (
                  <LoaderCircle size={16} className="smartmail-spinning" />
                ) : (
                  <Send size={16} />
                )}
                Send Email
              </button>
            </div>
          </div>
        </div>
      </section>
    );
  }
  return (
    <section className="inbox-page">
      <div className="inbox-topbar">
        <div className="inbox-title-area">
          <div className="inbox-title-icon">
            <Mail size={21} />
          </div>
          <div>
            <h1>Inbox</h1>
            <p>All your emails in one secure place</p>
          </div>
        </div>

        <div className="inbox-actions">
          {folder !== "Drafts" && visibleEmails.length > 0 && (
            <button type="button" className="filter-btn" onClick={toggleSelectAll}>
              {allVisibleSelected ? "Deselect All" : "Select All"}
            </button>
          )}
          <button
            type="button"
            className="smartmail-compose-btn"
            onClick={startCompose}
          >
            <Plus size={17} />
            Compose
          </button>
        </div>
      </div>

      {composeMessage && (
        <div className="smartmail-compose-success" role="status">
          {composeMessage}
        </div>
      )}

      <div className="inbox-summary">
        {(["Inbox", "Starred", "Drafts", "Bin"] as MailFolder[]).map((name) => (
          <button
            key={name}
            type="button"
            className={folder === name ? "filter-option active" : "filter-option"}
            onClick={() => {
              setFolder(name);
              setEmailFilter("All");
              setSearch("");
            }}
          >
            {name === "Inbox" ? <InboxIcon size={17} /> :
              name === "Starred" ? <Star size={17} /> :
              name === "Drafts" ? <FileText size={17} /> :
              <Trash2 size={17} />}
            {name}
            {name === "Inbox" && ` ${counts.inbox}`}
            {name === "Starred" && ` ${counts.starred}`}
            {name === "Drafts" && ` ${counts.drafts}`}
            {name === "Bin" && ` ${counts.bin}`}
          </button>
        ))}
      </div>

      <div className="inbox-connection-status">
        {error ? (
          <span>{`Gmail connection error: ${error}`}</span>
        ) : (
          <span>
          </span>
        )}
      </div>

      <div className="inbox-toolbar">
        <div className="inbox-search">
          <Search size={17} />
          <input
            type="search"
            placeholder={folder === "Drafts" ? "Search drafts..." : "Search inbox..."}
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch("")}
              aria-label="Clear search"
            >
              <X size={15} />
            </button>
          )}
        </div>

        {folder === "Inbox" && (
          <div className="filter-wrapper">
            <button
              className="filter-btn"
              type="button"
              onClick={() => setFilterOpen((value) => !value)}
            >
              <SlidersHorizontal size={16} />
              Filter
            </button>

            {filterOpen && (
              <div className="filter-menu">
                {(["All", "Spam", "Phishing", "Unclassified"] as EmailFilter[]).map((option) => (
                  <button
                    key={option}
                    type="button"
                    className={emailFilter === option ? "filter-option active" : "filter-option"}
                    onClick={() => {
                      setEmailFilter(option);
                      setFilterOpen(false);
                    }}
                  >
                    {option}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      <div className="inbox-list-heading">
        <strong>{folder === "Inbox" ? "Inbox" : folder}</strong>
        <span>
          {folder === "Drafts" && draftsLoading
            ? "Loading drafts..."
            : folder === "Inbox" && emailFilter === "Phishing" && overrideValidationStatus !== "validated"
              ? overrideValidationStatus === "pending" ? "Verifying saved Inbox overrides…" : "Override verification unavailable; showing warnings"
            : `${visibleEmails.length} ${folder === "Drafts" ? "drafts" : "emails"}`}
        </span>
      </div>

      <div className="inbox-list">
        {visibleEmails.length === 0 ? (
          <div className="empty-inbox">
            {loading || (folder === "Drafts" && draftsLoading)
              || (folder === "Inbox" && emailFilter === "Phishing" && overrideValidationStatus === "pending") ? (
              <>
                <RefreshCw size={28} />
                <h2>Loading...</h2>
              </>
            ) : error && folder === "Inbox" ? (
              <>
                <Mail size={28} />
                <h2>Gmail connection unavailable</h2>
                <p>Use refresh to try again.</p>
              </>
            ) : (
              <>
                <InboxIcon size={28} />
                <h2>
                  {folder === "Drafts" ? "No drafts available" :
                    folder === "Bin" ? "Bin is empty" :
                    folder === "Starred" ? "No starred emails" :
                    emailFilter === "Spam" ? "No spam emails found" :
                    
                    emailFilter === "Unclassified" ? "No unclassified emails" :
                    folder === "Inbox" && emailFilter === "Phishing" && overrideValidationStatus === "failed" ? "Saved Inbox overrides could not be verified. Phishing warnings remain active." :
                    "No emails found"}
                </h2>
              </>
            )}
          </div>
        ) : (
          visibleEmails.slice(0, renderLimit).map((email) => (
            <article
              className={email.unread ? "inbox-email unread" : "inbox-email"}
              key={email.id}
              style={{ contentVisibility: "auto", containIntrinsicSize: "0 88px" }}
              onClick={() => {
                if (folder === "Drafts") {
                  const draft = drafts.find((item) => item.id === email.id);
                  if (draft) editDraft(draft);
                } else {
                  void openEmail(email);
                }
              }}
            >
              <div className="email-checkbox" onClick={(event) => event.stopPropagation()}>
                <input type="checkbox" checked={selectedEmailIds.includes(email.id)} onChange={() => toggleEmailSelection(email.id)} aria-label={`Select ${email.subject}`} />
              </div>

              {folder !== "Drafts" && (
                <button
                  className={starred.includes(email.id) ? "star-btn starred" : "star-btn"}
                  type="button"
                  onClick={(event) => {
                    event.stopPropagation();
                    toggleStar(email.id);
                  }}
                  title="Star email"
                >
                  <Star size={17} fill={starred.includes(email.id) ? "currentColor" : "none"} />
                </button>
              )}

              <div className="inbox-sender">
                <strong>{email.sender}</strong>
                <span>{email.address}</span>
              </div>

              <div className="inbox-message">
                <strong>{email.subject}</strong>
                <span> — {email.preview}</span>
              </div>

              {folder === "Drafts" ? (
                <span className="inbox-status">
                  <FileText size={12} />
                  Draft
                </span>
              ) : (
                <>
                  <span className={`inbox-status ${(email.classification ?? "Pending").toLowerCase()}`}>
                    {email.classification === "Safe" ? <ShieldCheck size={12} /> :
                      email.classification === "Spam" || email.classification === "Phishing" || email.classification === "Review" ? <AlertTriangle size={12} /> : null}
                    {email.classification ?? "Analysis pending"}
                  </span>
                  {email.userInboxOverride && <span className="inbox-status">Moved to Inbox by user</span>}

                  <span className="inbox-status">
                    <Mail size={12} />
                    {email.unread ? "Unread" : "Read"}
                  </span>
                </>
              )}

              <span className="inbox-time">{email.time}</span>

              {folder === "Drafts" ? (
                <button
                  className="email-more-btn"
                  type="button"
                  title="Delete draft"
                  onClick={(event) => {
                    event.stopPropagation();
                    void deleteDraft(email.id);
                  }}
                >
                  <Trash2 size={16} />
                </button>
              ) : folder === "Bin" ? (
                <button
                  className="email-more-btn"
                  type="button"
                  title="Restore email"
                  onClick={(event) => {
                    event.stopPropagation();
                    restore(email.id);
                  }}
                >
                  <RotateCcw size={16} />
                </button>
              ) : (
                <button
                  className="email-more-btn"
                  type="button"
                  title="Move to Bin"
                  onClick={(event) => {
                    event.stopPropagation();
                    moveToBin(email.id);
                  }}
                >
                  <Trash2 size={16} />
                </button>
              )}
            </article>
          ))
        )}
        {visibleEmails.length > renderLimit && (
          <button type="button" onClick={() => setRenderLimit((current) => current + 50)}>Load 50 more</button>
        )}
      </div>

      <div className="inbox-footer">
        {folder === "Inbox" && emailFilter === "Phishing" && overrideValidationStatus !== "validated"
          ? overrideValidationStatus === "pending"
            ? "Verifying saved Inbox overrides…"
            : "Override verification unavailable; Phishing warnings remain active."
          : `Showing ${Math.min(renderLimit, visibleEmails.length)} of ${filteredEmails.length} emails`}
      </div>

    </section>
  );
}













