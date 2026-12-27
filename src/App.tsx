import "./App.css";
import { API_BASE } from "./api";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import type { KeyboardEvent } from "react";

import {
  LayoutDashboard,
  Inbox as InboxIcon,
  ShieldCheck,
  ScanSearch,
  Brain,
  ChartLine,
  FolderOpen,
  ShieldAlert,
  Settings,
  Bell,
  Mail,
  Ban,
  AlertTriangle,
  ChevronRight,
  Loader2,
  RefreshCw,
  ClipboardCheck,
} from "lucide-react";

import DashboardPhishingFeedback from "./components/DashboardPhishingFeedback";
import PhishingWarningBanner from "./components/PhishingWarningBanner";
import { buildPhishingExplanation, sanitizeCachedPhishingExplanation, sanitizePhishingExplanationRecoveryStatus, updateOneCachedPhishingExplanation, updateOneCachedPhishingExplanationStatus, type PhishingExplanation, type PhishingExplanationRecoveryStatus } from "./utils/phishingExplanation";
import { AccountRequestRegistry } from "./utils/accountRequestRegistry";
import {
  getCategoryCacheKey,
  readAndCompactCategoryCache,
} from "./utils/categoryCacheStorage";
import type { POC4SourceEmail } from "./utils/poc4SafeEligibility";
import {
  applyValidatedInboxOverrides,
  getFinalPhishingCount,
  isActivePhishingEmail,
  preserveCachedInboxOverrideAsUntrustedHint,
  type InboxOverrideValidationStatus,
} from "./utils/poc8DashboardHydration";
import LoginApp from "./pages/loginApp";

const Inbox = lazy(() => import("./pages/Inbox"));
const EmailDetection = lazy(() => import("./pages/EmailDetection"));
const Categories = lazy(() => import("./pages/Categories"));
const SpamPhishing = lazy(() => import("./pages/SpamPhishing"));
const SettingsPage = lazy(() => import("./pages/Settings"));
const NotificationsPage = lazy(() => import("./pages/Notifications"));

type DashboardView =
  | "Dashboard"
  | "Notifications"
  | "Profile"
  | "Total Emails"
  | "Safe Emails"
  | "Spam Emails"
  | "Phishing Emails";

type EmailStatus = "Safe" | "Spam" | "Unclassified";
type PhishingStatus = "Phishing" | "Legitimate" | "Review" | "Unclassified";
type FinalClassification = "Safe" | "Spam" | "Phishing" | "Review" | "Pending";

export type SharedInboxEmail = {
  id: string;
  sender: string;
  address: string;
  display_name?: string;
  receiver?: string;
  reply_to?: string;
  html_body?: string;
  subject: string;
  preview: string;
  time: string;
  status: EmailStatus;
  classification?: FinalClassification;
  classificationVersion?: string;
  phishingStatus?: PhishingStatus;
  poc3Decision?: PhishingStatus;
  reviewRequired?: boolean;
  reviewReasons?: string[];
  manualSafeOverride?: boolean;
  originalPhishingStatus?: PhishingStatus;
  body?: string;
  unread?: boolean;
  headers?: Record<string, string>;
  phishingExplanation?: PhishingExplanation;
  phishingExplanationRecoveryStatus?: PhishingExplanationRecoveryStatus;
  userInboxOverride?: boolean;
};

type SelectedEmail = SharedInboxEmail & {
  inbox_tab?: string | null;
  classification_rule_id?: string | null;
  classification_explanation?: string | null;
  routing_reason_code?: string | null;
  routing_explanation?: string | null;
  cachedUserInboxOverrideHint?: boolean;
};

type ValidatedFeedbackCorrection = {
  email_id: string;
  classification?: "Safe";
  classification_version?: string;
  folder_override?: "INBOX";
};

function userFriendlyReviewExplanation(reviewReasons?: string[]): string | null {
  const reasons = (reviewReasons ?? [])
    .filter((reason): reason is string => typeof reason === "string")
    .map((reason) => reason.trim().toLowerCase().replace(/\s+/g, " "));

  for (const reason of reasons) {
    if (reason.includes("unexpected prize claim combines required identity verification")) {
      return "An unexpected prize message asks for identity verification and includes inconsistent sender or organizer information. Its legitimacy has not been confirmed.";
    }
    if (reason.includes("a prize claim requests sensitive information or requires identity verification")) {
      return "The prize message requests sensitive information or identity verification, and the available evidence does not confirm its legitimacy.";
    }
    if (reason.includes("recipient consent or sender authorization remains unresolved")) {
      return "The message appears promotional, but the available information does not confirm that it was requested or sent by an authorized source.";
    }
    if (reason.includes("genuine verification workflow affirmatively requests additional sensitive information")) {
      return "The verification message also requests additional sensitive information. Confirm the request before responding.";
    }
    if (reason.includes("independent action-link, sender, authentication, or model signals")) {
      return "The message has unresolved sender, authentication, or link concerns. Review it before taking action.";
    }
    if (reason.includes("contextually connected request for sensitive information")) {
      return "The message includes a request for sensitive information that could not be verified. Confirm the request through a trusted channel before responding.";
    }
    if (reason.includes("ties an account restriction or loss consequence to a recipient-directed action")) {
      return "The message connects an account restriction or possible loss to an action you are asked to take. Verify the request before acting.";
    }
    if (reason.includes("unresolved recipient-directed financial action")) {
      return "The message includes an unresolved financial action. Verify it through a trusted channel before proceeding.";
    }
  }

  return null;
}

function savePhishingExplanationForUser(userId: string, emailId: string, explanation: PhishingExplanation): boolean {
  if (!userId || localStorage.getItem(getVersionKey(userId)) !== EMAIL_CACHE_VERSION) return false;
  const cacheKey = getEmailCacheKey(userId);
  const raw = localStorage.getItem(cacheKey);
  if (!raw) return false;

  try {
    const parsed = JSON.parse(raw);
    const updated = updateOneCachedPhishingExplanation(
      parsed,
      emailId,
      EMAIL_CACHE_VERSION,
      explanation,
    );
    if (!updated.updated) return false;
    const cachedRecord = Array.isArray(updated.records)
      ? updated.records.find((item) => item && typeof item === "object" && String((item as Record<string, unknown>).id ?? "") === emailId) as Record<string, unknown> | undefined
      : undefined;
    if (!cachedRecord || cachedRecord.manualSafeOverride === true
        || normalizeFinalClassification(cachedRecord.classification) !== "Phishing") return false;
    localStorage.setItem(cacheKey, JSON.stringify(updated.records));
    return true;
  } catch {
    return false;
  }
}

function savePhishingExplanationStatusForUser(userId: string, emailId: string, status: PhishingExplanationRecoveryStatus): boolean {
  if (!userId || localStorage.getItem(getVersionKey(userId)) !== EMAIL_CACHE_VERSION) return false;
  const cacheKey = getEmailCacheKey(userId);
  const raw = localStorage.getItem(cacheKey);
  if (!raw) return false;
  try {
    const updated = updateOneCachedPhishingExplanationStatus(JSON.parse(raw), emailId, EMAIL_CACHE_VERSION, status);
    if (!updated.updated) return false;
    localStorage.setItem(cacheKey, JSON.stringify(updated.records));
    return true;
  } catch {
    return false;
  }
}

type AuthenticatedUser = {
  id: string;
  name: string;
  email: string;
  role: string;
};

type GmailMetadataProgress = {
  total: number | null;
  fetched: number;
  pending: number | null;
  failed: number;
  status: string;
  version: number;
  backgroundActive: boolean;
  failureCode?: string | null;
  terminationReason?: string | null;
};


const EMAIL_CACHE_VERSION = "13";
const PREVIOUS_EMAIL_CACHE_VERSION = "12";

const getEmailCacheKey = (userId: string) =>
  `smartmail_classified_emails_v12_user_${userId}`;

const getPreviousEmailCacheKey = (userId: string) =>
  `smartmail_classified_emails_v11_user_${userId}`;


const getVersionKey = (userId: string) =>
  `smartmail_classification_version_user_${userId}`;

function hasLocalStorageKey(key: string): boolean {
  try { return localStorage.getItem(key) !== null; } catch { return false; }
}

function readLocalStorageValue(key: string): string | null {
  try { return localStorage.getItem(key); } catch { return null; }
}

const getCategoryRefreshKey = (userId: string) =>
  `phishsense:categories:refresh-pending:${userId}`;

const LEGACY_CACHE_KEYS = [
  "smartmail_classified_emails_v2",
  "smartmail_classified_emails_v3",
  "smartmail_classified_emails_v4",
  "smartmail_classified_emails_v6",
  "smartmail_classified_emails_v7",
  "smartmail_classified_emails_v8",
  "smartmail_classified_emails_v9",
  "smartmail_classified_emails_v10",
  "smartmail_scan_results",
];

function normalizeFinalClassification(value: unknown): FinalClassification {
  const normalized = String(value ?? "").trim().toLowerCase();
  if (normalized === "safe") return "Safe";
  if (normalized === "spam") return "Spam";
  if (normalized === "phishing") return "Phishing";
  if (normalized === "review") return "Review";
  return "Pending";
}
function statusForClassification(value: FinalClassification): EmailStatus {
  if (value === "Safe") return "Safe";
  if (value === "Spam") return "Spam";
  return "Unclassified";
}
function phishingStatusForClassification(value: FinalClassification): PhishingStatus {
  if (value === "Phishing") return "Phishing";
  if (value === "Review") return "Review";
  if (value === "Safe" || value === "Spam") return "Legitimate";
  return "Unclassified";
}

function normalizePhishingStatus(value: unknown): PhishingStatus {
  const normalized = String(value ?? "")
    .trim()
    .toLowerCase()
    .replace(/[_-]+/g, " ");

  if (["phishing", "phish", "malicious"].includes(normalized)) {
    return "Phishing";
  }

  if (
    [
      "legitimate",
      "legit",
      "safe",
      "ham",
      "non phishing",
      "not phishing",
    ].includes(normalized)
  ) {
    return "Legitimate";
  }

  if (["review", "needs review"].includes(normalized)) {
    return "Review";
  }

  return "Unclassified";
}

function readCachedEmails(
  userId: string,
  cacheKey = getEmailCacheKey(userId)
): SelectedEmail[] {
  try {
    const saved = localStorage.getItem(cacheKey);
    if (!saved) return [];
    const parsed = JSON.parse(saved);
    if (!Array.isArray(parsed)) return [];
    const uniqueEmails = new Map<string, SelectedEmail>();
    for (const email of parsed) {
      if (!email || typeof email !== "object") continue;
      const id = String(email.id ?? "").trim();
      if (!id) continue;
      const classification = normalizeFinalClassification(email.classification);
      uniqueEmails.set(id, {
        id, sender: String(email.sender ?? "Unknown Sender"),
        address: String(email.address ?? ""),
        subject: String(email.subject ?? "(No subject)"),
        preview: String(email.preview ?? "").slice(0, 200),
        time: String(email.time ?? ""), unread: Boolean(email.unread),
        status: statusForClassification(classification), classification,
        classificationVersion: typeof email.classificationVersion === "string" ? email.classificationVersion : undefined,
        phishingStatus: phishingStatusForClassification(classification),
        poc3Decision: normalizePhishingStatus(email.poc3Decision),
        reviewRequired: email.reviewRequired === true,
        manualSafeOverride: email.manualSafeOverride === true,
        ...preserveCachedInboxOverrideAsUntrustedHint({
          userInboxOverride: email.userInboxOverride === true,
        }),
        originalPhishingStatus: email.originalPhishingStatus ? normalizePhishingStatus(email.originalPhishingStatus) : undefined,
        reviewReasons: Array.isArray(email.reviewReasons) ? email.reviewReasons.map((reason: unknown) => String(reason)) : [],
        phishingExplanation: sanitizeCachedPhishingExplanation(email.phishingExplanation),
        phishingExplanationRecoveryStatus: sanitizePhishingExplanationRecoveryStatus(email.phishingExplanationRecoveryStatus),
      });
    }
    return Array.from(uniqueEmails.values());
  } catch (error) {
    console.error("Could not read this user's email cache:", error);
    return [];
  }
}

function readPreviousClassificationsAsPending(userId: string): SelectedEmail[] {
  return readCachedEmails(userId, getPreviousEmailCacheKey(userId)).map((email) => {
    if (email.manualSafeOverride) return { ...email, status: "Safe", classification: "Safe",
      classificationVersion: EMAIL_CACHE_VERSION, phishingStatus: "Legitimate",
      reviewRequired: false, reviewReasons: [] };
    return { ...email, status: "Unclassified", classification: "Pending",
      classificationVersion: PREVIOUS_EMAIL_CACHE_VERSION, phishingStatus: "Unclassified",
      poc3Decision: "Unclassified", reviewRequired: false, reviewReasons: [] };
  });
}

function saveCachedEmails(userId: string, emails: SelectedEmail[]) {
  try {
    const uniqueEmails = new Map<string, SelectedEmail>();

    for (const email of emails) {
      if (!email.id) continue;

      uniqueEmails.set(email.id, email);
    }

    const classifiedOnly = Array.from(uniqueEmails.values()).map((email) => ({
      id: email.id,
      sender: email.sender,
      address: email.address,
      subject: email.subject,
      preview: String(email.preview ?? "").slice(0, 160),
      time: email.time,
      unread: Boolean(email.unread),
      status: email.status,
      phishingStatus: email.phishingStatus ?? "Unclassified",
      classification: email.classification ?? "Pending",
      classificationVersion: email.manualSafeOverride ? EMAIL_CACHE_VERSION : email.classificationVersion ?? PREVIOUS_EMAIL_CACHE_VERSION,
      poc3Decision: email.poc3Decision ?? "Unclassified",
      reviewRequired: email.classification === "Review",
      reviewReasons: email.reviewReasons ?? [],
      ...(email.classification === "Phishing" && email.phishingExplanation
        ? { phishingExplanation: sanitizeCachedPhishingExplanation(email.phishingExplanation) }
        : {}),
      ...(email.classification === "Phishing" && email.phishingExplanationRecoveryStatus
        ? { phishingExplanationRecoveryStatus: sanitizePhishingExplanationRecoveryStatus(email.phishingExplanationRecoveryStatus) }
        : {}),
      manualSafeOverride: email.manualSafeOverride === true,
      userInboxOverride: email.userInboxOverride === true,
      originalPhishingStatus: email.originalPhishingStatus,
    }));

    localStorage.setItem(
      getEmailCacheKey(userId),
      JSON.stringify(classifiedOnly)
    );

    localStorage.setItem(getVersionKey(userId), EMAIL_CACHE_VERSION);

    window.dispatchEvent(new Event("smartmail-classifications-updated"));
  } catch (error) {
    console.error(
      "Could not save this user's classification results:",
      error
    );
  }
}

function extractEmailBody(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (!value || typeof value !== "object") return "";

  const body = value as Record<string, unknown>;

  const textValue =
    body.bodyText ??
    body.body ??
    body.text ??
    body.plainText ??
    body.content ??
    "";

  if (typeof textValue === "string" && textValue.trim()) {
    return textValue.trim();
  }

  const htmlValue =
    body.bodyHtml ??
    body.html ??
    body.htmlBody ??
    "";

  if (typeof htmlValue !== "string" || !htmlValue.trim()) {
    return "";
  }

  return htmlValue
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|tr|li|h[1-6])>/gi, "\n")
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#(\d+);/g, (_match, code) =>
      String.fromCharCode(Number(code))
    )
    .replace(/\s+/g, " ")
    .trim();
}



function App() {
  const [page, setPage] = useState("Login");
  const [previousPage, setPreviousPage] = useState("Dashboard");

  const [isDarkMode, setIsDarkMode] = useState(() => {
    try {
      return localStorage.getItem("smartmail_theme") === "dark";
    } catch {
      return false;
    }
  });

  const [dashboardView, setDashboardView] =
    useState<DashboardView>("Dashboard");

  const [selectedRecentEmail, setSelectedRecentEmail] =
    useState<SelectedEmail | null>(null);

  const [gmailEmails, setGmailEmails] = useState<SelectedEmail[]>([]);
  const [classifiedEmails, setClassifiedEmails] =
    useState<SelectedEmail[]>([]);

  const [currentUser, setCurrentUser] =
    useState<AuthenticatedUser | null>(null);
  const [folderOverrideValidation, setFolderOverrideValidation] = useState<{
    userId: string | null;
    status: InboxOverrideValidationStatus;
  }>({ userId: null, status: "pending" });

  const [showAccountMenu, setShowAccountMenu] = useState(false);
  const [isLoadingEmails, setIsLoadingEmails] = useState(false);
  const [emailError, setEmailError] = useState("");
  const [hasLoadedEmails, setHasLoadedEmails] = useState(false);
  const [inboxMetadataProgress, setInboxMetadataProgress] =
    useState<GmailMetadataProgress | null>(null);
  const [inboxMetadataNotice, setInboxMetadataNotice] = useState("");
  const [bodyFetchNotice, setBodyFetchNotice] = useState("");
  const [isRetryingBodies, setIsRetryingBodies] = useState(false);
  const [bodyRetryAvailable, setBodyRetryAvailable] = useState(false);
  const [bodyRetryGeneration, setBodyRetryGeneration] = useState(0);

  const [isLoadingNotifications, setIsLoadingNotifications] =
    useState(false);
  const [notificationError, setNotificationError] = useState("");

  const activeUserIdRef = useRef<string | null>(null);
  const phishingExplanationRecoveryRef = useRef<Set<string>>(new Set());
  const feedbackCorrectionsRef = useRef(
    new Map<string, Promise<Map<string, ValidatedFeedbackCorrection>>>()
  );
  const feedbackCorrectionsValidationRef = useRef(
    new Map<string, InboxOverrideValidationStatus>()
  );
  const outstandingRequestControllersRef = useRef(new AccountRequestRegistry());
  const metadataSyncStartedRef = useRef(new Set<string>());
  const bodyCacheCountsRef = useRef(new Map<string, number>());
  const loadClassifiedEmailsRef = useRef<
    ((forceRefresh?: boolean, retryPending?: boolean, useCachedInboxOnly?: boolean) => Promise<void>) | null
  >(null);

  const createTrackedRequestController = () => {
    return outstandingRequestControllersRef.current.create();
  };

  const releaseTrackedRequestController = (controller: AbortController) => {
    outstandingRequestControllersRef.current.release(controller);
  };

  const cancelOutstandingRequests = () => {
    outstandingRequestControllersRef.current.cancelAll();
  };

  const getValidatedFeedbackCorrections = (userId: string) => {
    const pending = feedbackCorrectionsRef.current.get(userId);
    if (pending) return pending;
    feedbackCorrectionsValidationRef.current.set(userId, "pending");
    const request = fetch(`${API_BASE}/api/feedback/corrections`, {
      method: "GET",
      credentials: "include",
      signal: AbortSignal.timeout(15_000),
    }).then(async (response) => {
      if (!response.ok) {
        feedbackCorrectionsValidationRef.current.set(userId, "failed");
        return new Map<string, ValidatedFeedbackCorrection>();
      }
      const payload = await response.json();
      if (activeUserIdRef.current !== userId || payload?.success !== true) {
        feedbackCorrectionsValidationRef.current.set(userId, "failed");
        return new Map<string, ValidatedFeedbackCorrection>();
      }
      feedbackCorrectionsValidationRef.current.set(
        userId,
        payload.validation_unavailable === true
          ? "failed"
          : payload.validation_pending === true
            ? "pending"
            : "validated",
      );
      const safeCorrections = Array.isArray(payload.corrections) ? payload.corrections : [];
      const folderOverrides = Array.isArray(payload.folder_overrides) ? payload.folder_overrides : [];
      return new Map<string, ValidatedFeedbackCorrection>(
        [...safeCorrections, ...folderOverrides]
          .filter((item: unknown): item is ValidatedFeedbackCorrection => {
            if (!item || typeof item !== "object") return false;
            const correction = item as Partial<ValidatedFeedbackCorrection>;
            return typeof correction.email_id === "string" && (
              (correction.classification === "Safe" && correction.classification_version === EMAIL_CACHE_VERSION)
              || correction.folder_override === "INBOX"
            );
          })
          .map((item: ValidatedFeedbackCorrection) => [item.email_id, item])
      );
    }).catch(() => {
      feedbackCorrectionsRef.current.delete(userId);
      feedbackCorrectionsValidationRef.current.set(userId, "failed");
      return new Map<string, ValidatedFeedbackCorrection>();
    });
    feedbackCorrectionsRef.current.set(userId, request);
    return request;
  };

  const applyValidatedInboxOverride = (emailId: string, responseUserId: string) => {
    const userId = activeUserIdRef.current;
    if (!userId || responseUserId !== userId || !emailId) return;
    feedbackCorrectionsRef.current.delete(userId);
    const update = (email: SelectedEmail): SelectedEmail => ({
      ...email,
      userInboxOverride: true,
      cachedUserInboxOverrideHint: false,
    });
    setClassifiedEmails((items) => items.map((email) => email.id === emailId ? update(email) : email));
    setGmailEmails((items) => items.map((email) => email.id === emailId ? update(email) : email));
    const cachedEmails = readCachedEmails(userId);
    if (cachedEmails.some((email) => email.id === emailId)) {
      saveCachedEmails(userId, cachedEmails.map((email) => email.id === emailId ? update(email) : email));
    }
    window.dispatchEvent(new Event("smartmail-classifications-updated"));
  };

  const applyValidatedSafeCorrection = (emailId: string, version: string, responseUserId: string) => {
    const userId = activeUserIdRef.current;
    if (!userId || responseUserId !== userId || !emailId || version !== EMAIL_CACHE_VERSION) return;
    feedbackCorrectionsRef.current.delete(userId);
    const update = (email: SelectedEmail): SelectedEmail => ({
      ...email,
      status: "Safe",
      classification: "Safe",
      classificationVersion: version,
      phishingStatus: "Legitimate",
      reviewRequired: false,
      reviewReasons: [],
      phishingExplanation: undefined,
      phishingExplanationRecoveryStatus: undefined,
    });
    const cached = readCachedEmails(userId);
    if (cached.some((email) => email.id === emailId)) {
      saveCachedEmails(userId, cached.map((email) => email.id === emailId ? update(email) : email));
    }
    setClassifiedEmails((items) => items.map((email) => email.id === emailId ? update(email) : email));
    setGmailEmails((items) => items.map((email) => email.id === emailId ? update(email) : email));
    try { localStorage.setItem(getCategoryRefreshKey(userId), EMAIL_CACHE_VERSION); } catch (error) {
      console.warn("Could not queue an account-scoped category refresh after correction:", error);
    }
    window.dispatchEvent(new Event("smartmail-classifications-updated"));
  };

  const classificationPromiseRef = useRef<{
    userId: string;
    promise: Promise<SelectedEmail[]>;
  } | null>(null);

  const getAuthenticatedUser =
    async (): Promise<AuthenticatedUser> => {
      const controller = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 30_000);
      let response: Response;
      let data: unknown;
      try {
        response = await fetch(`${API_BASE}/api/auth/me`, {
          method: "GET",
          credentials: "include",
          headers: { Accept: "application/json" },
          signal: controller.signal,
        });
        data = await response.json();
      } catch (error) {
        if (controller.signal.aborted) {
          throw new Error("Account verification timed out. Please try again.");
        }
        throw error;
      } finally {
        window.clearTimeout(timeout);
      }

      if (!response.ok) {
        throw new Error(
          `Could not identify the logged-in user. Server returned ${response.status}.`
        );
      }

      const asRecord = (value: unknown): Record<string, unknown> =>
        value && typeof value === "object" && !Array.isArray(value)
          ? (value as Record<string, unknown>)
          : {};
      const dataRecord = asRecord(data);
      const nestedData = asRecord(dataRecord.data);
      const user = asRecord(
        dataRecord.user ?? nestedData.user ?? dataRecord.data ?? data
      );

      const rawId =
        user.user_id ?? user.id ?? dataRecord.user_id ?? dataRecord.id;

      if (
        rawId === undefined ||
        rawId === null ||
        String(rawId).trim() === ""
      ) {
        throw new Error(
          "The authentication response did not contain a user ID."
        );
      }

      const firstName = String(
        user.first_name ?? user.firstName ?? ""
      ).trim();

      const lastName = String(
        user.last_name ?? user.lastName ?? ""
      ).trim();

      const fullName =
        user.full_name ??
        user.fullName ??
        user.name ??
        user.username ??
        [firstName, lastName].filter(Boolean).join(" ");

      const email = String(
        user.email ?? user.email_address ?? dataRecord.email ?? ""
      ).trim();

      return {
        id: String(rawId),
        name: String(fullName ?? "").trim() || email || "User",
        email,
        role: String(user.role ?? "User"),
      };
    };

  const activateUser = (user: AuthenticatedUser) => {
    const previousUserId = activeUserIdRef.current;
    const accountChanged = previousUserId !== user.id;

    if (accountChanged) {
      cancelOutstandingRequests();
      bodyCacheCountsRef.current.clear();
    }

    activeUserIdRef.current = user.id;
    setCurrentUser(user);

    if (!accountChanged) return;

    setFolderOverrideValidation({ userId: user.id, status: "pending" });

    // Compact only this authenticated account's Categories cache before the
    // next classification save can encounter origin storage pressure.
    readAndCompactCategoryCache(localStorage, getCategoryCacheKey(user.id));

    phishingExplanationRecoveryRef.current.clear();
    metadataSyncStartedRef.current.clear();
    feedbackCorrectionsRef.current.delete(user.id);
    setGmailEmails([]);
    setSelectedRecentEmail(null);
    setClassifiedEmails([]);
    setHasLoadedEmails(false);
    setEmailError("");
    setInboxMetadataProgress(null);
    setInboxMetadataNotice("");
    setBodyFetchNotice("");
    setBodyRetryAvailable(false);
    setNotificationError("");
    setShowAccountMenu(false);

    classificationPromiseRef.current = null;

    const currentCache = readCachedEmails(user.id);
    const userCache = hasLocalStorageKey(getEmailCacheKey(user.id))
      ? currentCache
      : readPreviousClassificationsAsPending(user.id);
    setClassifiedEmails(userCache);
    setGmailEmails(userCache);
    setHasLoadedEmails(userCache.length > 0);

    console.info(
      `Activated account ${user.id}. Loaded ${userCache.length} cached classifications.`
    );
  };

  const clearActiveUser = () => {
    cancelOutstandingRequests();
    bodyCacheCountsRef.current.clear();
    activeUserIdRef.current = null;
    classificationPromiseRef.current = null;
    metadataSyncStartedRef.current.clear();

    setCurrentUser(null);
    setFolderOverrideValidation({ userId: null, status: "pending" });
    setGmailEmails([]);
    setClassifiedEmails([]);
    setSelectedRecentEmail(null);
    setHasLoadedEmails(false);
    setInboxMetadataProgress(null);
    setInboxMetadataNotice("");
    setBodyFetchNotice("");
    setBodyRetryAvailable(false);

    setIsLoadingEmails(false);
    setIsLoadingNotifications(false);

    setEmailError("");
    setNotificationError("");
    setShowAccountMenu(false);

    setDashboardView("Dashboard");
    setPreviousPage("Dashboard");
  };

  const signOutToLogin = () => {
    clearActiveUser();
    setPage("Login");
  };

  useEffect(() => {
    const theme = isDarkMode ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", theme);

    try {
      localStorage.setItem("smartmail_theme", theme);
    } catch (error) {
      console.error("Could not save theme preference:", error);
    }
  }, [isDarkMode]);

  const fetchGmailEmails = async (
    userId: string
  ): Promise<SelectedEmail[]> => {
    const uniqueEmails = new Map<string, SelectedEmail>();
    const knownById = new Map<string, SelectedEmail>();
    for (const email of [
      ...readCachedEmails(userId),
      ...gmailEmails,
      ...classifiedEmails,
    ]) {
      if (email?.id) knownById.set(email.id, email);
    }

    const mapResponseEmails = (rawEmails: unknown[]): SelectedEmail[] => {
      const mapped = new Map<string, SelectedEmail>();
      for (const value of rawEmails) {
        const email = value as Record<string, unknown> | null;
        const rawId =
          email?.id ?? email?.email_id ?? email?.message_id ?? email?.messageId ?? email?.uid;
        const id = String(rawId ?? "").trim();
        if (!id || !email) continue;

        const incoming: SelectedEmail = {
          id,
          sender: String(email.sender_name ?? email.sender ?? "Unknown Sender"),
          address: String(email.address ?? email.sender_email ?? ""),
          display_name: String(email.sender_name ?? email.display_name ?? ""),
          receiver: String(email.receiver ?? email.to ?? ""),
          reply_to: String(email.reply_to ?? email.replyTo ?? ""),
          html_body: typeof email.html_body === "string" ? email.html_body : undefined,
          headers: email.headers && typeof email.headers === "object" ? email.headers as Record<string, string> : undefined,
          subject: String(email.subject ?? "(No subject)"),
          preview: String(email.preview ?? ""),
          time: String(email.time ?? email.date ?? ""),
          unread:
            email.unread === true ||
            String(email.read_status ?? "").toLowerCase() === "unread" ||
            String(email.readStatus ?? "").toLowerCase() === "unread",
          status: "Unclassified",
          classification: "Pending",
          phishingStatus: "Unclassified",
        };
        const prior = knownById.get(id) ?? mapped.get(id);
        // Keep the user's cached folder, read state, star state and feedback
        // while refreshing only the Gmail metadata fields.
        mapped.set(id, prior ? {
          ...incoming,
          ...prior,
          id,
          sender: incoming.sender,
          address: incoming.address,
          display_name: incoming.display_name,
          receiver: incoming.receiver,
          reply_to: incoming.reply_to,
          subject: incoming.subject,
          preview: incoming.preview,
          time: incoming.time,
        } : incoming);
      }
      return Array.from(mapped.values());
    };

    const applyProgressiveSnapshot = (emails: SelectedEmail[]) => {
      for (const email of emails) uniqueEmails.set(email.id, email);
      const snapshot = Array.from(uniqueEmails.values());
      if (activeUserIdRef.current !== userId) return;
      const mergeCurrentState = (current: SelectedEmail[]) => {
        const currentById = new Map(current.map((email) => [email.id, email]));
        return snapshot.map((email) => {
          const prior = currentById.get(email.id);
          return prior ? {
            ...email,
            ...prior,
            id: email.id,
            sender: email.sender,
            address: email.address,
            display_name: email.display_name,
            receiver: email.receiver,
            reply_to: email.reply_to,
            subject: email.subject,
            preview: email.preview,
            time: email.time,
            headers: email.headers ?? prior.headers,
            html_body: prior.html_body ?? email.html_body,
          } : email;
        });
      };
      setGmailEmails((current) => mergeCurrentState(current));
      setClassifiedEmails((current) => mergeCurrentState(current));
    };

    const fetchSnapshot = async (sinceVersion?: number) => {
      const url = new URL(`${API_BASE}/api/poc1/emails`, window.location.origin);
      if (sinceVersion !== undefined) {
        url.searchParams.set("since_version", String(sinceVersion));
      }

      let lastError: unknown;
      for (let attempt = 0; attempt < 2; attempt += 1) {
        if (activeUserIdRef.current !== userId) return null;
        const controller = createTrackedRequestController();
        const timeout = window.setTimeout(() => controller.abort(), 90_000);
        try {
          const response = await fetch(url.toString(), {
            method: "GET",
            credentials: "include",
            signal: controller.signal,
          });
          if (!response.ok) {
            if (attempt === 0 && [429, 502, 503, 504].includes(response.status)) {
              await new Promise((resolve) => window.setTimeout(resolve, 600));
              continue;
            }
            throw new Error(`Gmail request failed. Server returned ${response.status}.`);
          }
          return await response.json();
        } catch (error) {
          lastError = error;
          if (activeUserIdRef.current !== userId || attempt > 0) throw error;
          await new Promise((resolve) => window.setTimeout(resolve, 600));
        } finally {
          window.clearTimeout(timeout);
          releaseTrackedRequestController(controller);
        }
      }
      throw lastError instanceof Error ? lastError : new Error("Gmail inbox request failed.");
    };

    let cursor = 0;
    let progress: GmailMetadataProgress = {
      total: null, fetched: 0, pending: null, failed: 0,
      status: "checking", version: 0, backgroundActive: false,
    };
    let currentData = await fetchSnapshot();
    if (!currentData || activeUserIdRef.current !== userId) return [];
    if (!Array.isArray(currentData.emails)) {
      throw new Error("Gmail returned an invalid email response.");
    }

    const applyResponse = (data: Record<string, unknown>) => {
      if (data.metadata_reset_required === true) uniqueEmails.clear();
      const records = Array.isArray(data.emails) ? data.emails : [];
      applyProgressiveSnapshot(mapResponseEmails(records));
      const rawProgress = data.metadata_progress && typeof data.metadata_progress === "object"
        ? data.metadata_progress as Record<string, unknown>
        : null;
      progress = rawProgress ? {
        total: typeof rawProgress.total_count === "number" ? rawProgress.total_count : null,
        fetched: typeof rawProgress.fetched_count === "number" ? rawProgress.fetched_count : uniqueEmails.size,
        pending: typeof rawProgress.pending_count === "number" ? rawProgress.pending_count : null,
        failed: typeof rawProgress.failed_count === "number" ? rawProgress.failed_count : 0,
        status: typeof rawProgress.status === "string" ? rawProgress.status : "complete",
        version: typeof rawProgress.version === "number" ? rawProgress.version : 0,
        backgroundActive: rawProgress.background_active === true,
      failureCode: typeof rawProgress.failure_code === "string" ? rawProgress.failure_code : null,
      terminationReason: typeof rawProgress.termination_reason === "string" ? rawProgress.termination_reason : null,
      } : {
        total: uniqueEmails.size,
        fetched: uniqueEmails.size,
        pending: 0,
        failed: 0,
        status: "complete",
        version: 0,
        backgroundActive: false,
      };
      cursor = progress.version;
      setInboxMetadataProgress(progress);
    };

    applyResponse(currentData as Record<string, unknown>);
    setInboxMetadataNotice("");

    const shouldPoll = () =>
      progress.status !== "complete" &&
      progress.status !== "failed" &&
      progress.status !== "unavailable";
    const backoffMs = [500, 1000, 2000, 4000, 8000];
    for (let poll = 0; poll < 160 && shouldPoll(); poll += 1) {
      await new Promise((resolve) => window.setTimeout(resolve, backoffMs[Math.min(poll, backoffMs.length - 1)]));
      if (activeUserIdRef.current !== userId) return [];
      currentData = await fetchSnapshot(cursor);
      if (!currentData || activeUserIdRef.current !== userId) return [];
      applyResponse(currentData as Record<string, unknown>);
    }

    if (activeUserIdRef.current !== userId) return [];
    if (progress.status === "unavailable") {
      setInboxMetadataNotice(
        "Gmail synchronization is unavailable. Cached messages remain visible; reconnect Gmail or refresh to retry."
      );
    } else if (progress.status === "failed") {
      setInboxMetadataNotice(
        `Inbox metadata is incomplete (${progress.fetched} of ${progress.total ?? "the available"} messages loaded). Existing messages remain available. Automatic retries were exhausted; use Refresh to try again.`
      );
    } else if (progress.status === "paused" || progress.status === "retrying") {
      setInboxMetadataNotice(
        `Gmail is temporarily delaying inbox sync. Automatic retry is scheduled (${progress.fetched} of ${progress.total ?? "the available"} messages loaded).`
      );
    } else if (shouldPoll()) {
      setInboxMetadataNotice(
        `Inbox sync is continuing in the background (${progress.fetched} of ${progress.total ?? "the available"} messages loaded).`
      );
    }
    return Array.from(uniqueEmails.values());
  };

  const fetchEmailDetails = async (
    email: SelectedEmail,
    userId: string
  ): Promise<SelectedEmail> => {
    if (activeUserIdRef.current !== userId) {
      throw new Error("The active account changed. Please try again.");
    }

    const response = await fetch(
      `${API_BASE}/api/poc1/emails/${encodeURIComponent(email.id)}`,
      {
        method: "GET",
        credentials: "include",
      }
    );

    if (!response.ok) {
      throw new Error("Could not load email details.");
    }

    const data = await response.json();

    if (activeUserIdRef.current !== userId) {
      throw new Error("The active account changed. Please try again.");
    }

    const details = data.email ?? data;

    return {
      ...email,
      preview: details.preview ?? email.preview,
      headers: details.headers && typeof details.headers === "object" ? details.headers : email.headers,
      display_name: String(details.sender_name ?? details.display_name ?? email.display_name ?? email.sender),
      reply_to: String(details.reply_to ?? details.replyTo ?? email.reply_to ?? ""),
      receiver: String(details.receiver ?? details.to ?? email.receiver ?? ""),
      html_body: typeof details.bodyHtml === "string" ? details.bodyHtml : email.html_body,
      body:
        details.bodyText ??
        details.body ??
        details.text ??
        details.bodyHtml ??
        email.preview,
    };
  };

  // The combined analyzer runs POC2 and POC3 once and returns both model
  // results alongside the authoritative routed classification.
  const classifyEmail = async (
    email: SelectedEmail,
    bodyText: string,
    userId: string
  ): Promise<SelectedEmail> => {
    const fullEmail: SelectedEmail = {
      ...email,
      body: bodyText,
    };

    if (activeUserIdRef.current !== userId) return fullEmail;

    if (!bodyText.trim()) {
      return {
        ...fullEmail,
        status: "Unclassified",
        phishingStatus: "Unclassified",
        classification: "Pending",
        classificationVersion: EMAIL_CACHE_VERSION,
        poc3Decision: "Unclassified",
        reviewRequired: false,
        reviewReasons: [],
      };
    }

    const payload = {
      subject: fullEmail.subject,
      sender: fullEmail.address
        ? `${fullEmail.sender} <${fullEmail.address}>`
        : fullEmail.sender,
      display_name: fullEmail.display_name || fullEmail.sender,
      receiver: fullEmail.receiver || "",
      reply_to: fullEmail.reply_to || "",
      body: bodyText,
      html_body: fullEmail.html_body || "",
      headers: fullEmail.headers ?? {},
    };

    const requestDetection = async (endpoint: string) => {
      if (activeUserIdRef.current !== userId) {
        throw new Error("Account changed during classification.");
      }

      const controller = createTrackedRequestController();
      const timeout = window.setTimeout(() => controller.abort(), 45_000);
      let response: Response;
      try {
        response = await fetch(`${API_BASE}${endpoint}`, {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
          signal: controller.signal,
        });
      } finally {
        window.clearTimeout(timeout);
        releaseTrackedRequestController(controller);
      }

      if (activeUserIdRef.current !== userId) {
        throw new Error("Account changed during classification.");
      }

      if (!response.ok) {
        throw new Error(`${endpoint} returned HTTP ${response.status}.`);
      }

      const result = await response.json();

      if (result?.success === false) {
        throw new Error(
          `${endpoint} returned an unsuccessful result: ${
            result?.message ?? result?.error ?? "Unknown error"
          }`
        );
      }

      return result;
    };

    const combinedOutcome = await requestDetection("/api/security/analyze")
      .then((value) => ({ status: "fulfilled" as const, value }))
      .catch((reason: unknown) => ({ status: "rejected" as const, reason }));

    if (activeUserIdRef.current !== userId) return fullEmail;

    if (activeUserIdRef.current !== userId) return fullEmail;
    const combinedResult = combinedOutcome.status === "fulfilled" ? combinedOutcome.value?.result : null;
    const classification = normalizeFinalClassification(combinedResult?.classification);
    const phishingStatus = phishingStatusForClassification(classification);
    const rawPrediction = String(combinedResult?.ml?.phishing?.raw_prediction ?? combinedResult?.ml?.phishing?.prediction ?? "").trim().toLowerCase();
    const poc3Decision: PhishingStatus = rawPrediction === "phishing" ? "Phishing" : rawPrediction === "legitimate" ? "Legitimate" : "Unclassified";
    const reviewRequired = classification === "Review";
    const reviewReasons = reviewRequired && combinedResult?.routing_explanation ? [String(combinedResult.routing_explanation)] : [];

    if (combinedOutcome.status === "rejected" || classification === "Pending") {
      console.error(`Combined analysis failed or returned an invalid classification for ${email.subject}:`, combinedOutcome.status === "rejected" ? combinedOutcome.reason : combinedResult);
    }

    const finalEmail: SelectedEmail = {
      ...fullEmail,
      status: statusForClassification(classification),
      phishingStatus,
      classification,
      classificationVersion: EMAIL_CACHE_VERSION,
      poc3Decision,
      reviewRequired,
      reviewReasons,
      inbox_tab: combinedResult?.inbox_tab ?? null,
      classification_rule_id: combinedResult?.classification_rule_id ?? null,
      classification_explanation: combinedResult?.classification_explanation ?? null,
      routing_reason_code: combinedResult?.routing_reason_code ?? null,
      routing_explanation: combinedResult?.routing_explanation ?? null,
      phishingExplanation: classification === "Phishing"
        ? (email.phishingExplanation ?? buildPhishingExplanation(combinedResult))
        : undefined,
      phishingExplanationRecoveryStatus: undefined,
    };

    return finalEmail;
  };

  const recoverPhishingExplanation = async (emailId: string): Promise<string> => {
    const userId = activeUserIdRef.current;
    if (!userId) return "Sign in again before refreshing this explanation.";

    const saveRecoveryStatus = (status: PhishingExplanationRecoveryStatus) => {
      if (activeUserIdRef.current !== userId || !savePhishingExplanationStatusForUser(userId, emailId, status)) return;
      const update = (items: SelectedEmail[]) => items.map((item) =>
        item.id === emailId ? { ...item, phishingExplanationRecoveryStatus: status } : item
      );
      setClassifiedEmails((items) => update(items));
      setGmailEmails((items) => update(items));
      window.dispatchEvent(new Event("smartmail-classifications-updated"));
    };

    const cachedEmail = readCachedEmails(userId).find((email) => email.id === emailId);
    if (!cachedEmail || cachedEmail.classification !== "Phishing" || cachedEmail.manualSafeOverride) {
      return "This email is no longer an eligible cached Phishing record; no data was changed.";
    }
    if (cachedEmail.classificationVersion !== EMAIL_CACHE_VERSION
        || localStorage.getItem(getVersionKey(userId)) !== EMAIL_CACHE_VERSION) {
      return "This cached classification is outdated; no targeted refresh was run.";
    }

    try {
      const fullEmail = await fetchEmailDetails(cachedEmail, userId);
      const body = String(fullEmail.body ?? "").trim();
      if (!body) {
        saveRecoveryStatus({ kind: "unavailable" });
        return "No readable body was available; the existing classification was left unchanged.";
      }
      if (activeUserIdRef.current !== userId) return "The active account changed; no cache was updated.";

      const response = await fetch(`${API_BASE}/api/security/analyze`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          subject: fullEmail.subject,
          sender: fullEmail.address ? `${fullEmail.sender} <${fullEmail.address}>` : fullEmail.sender,
          display_name: fullEmail.display_name || fullEmail.sender,
          receiver: fullEmail.receiver || "",
          reply_to: fullEmail.reply_to || "",
          body,
          html_body: fullEmail.html_body || "",
          headers: fullEmail.headers ?? {},
        }),
        signal: AbortSignal.timeout(45_000),
      });
      if (!response.ok) {
        saveRecoveryStatus({ kind: "unavailable" });
        return "The selected email could not be analysed; its existing classification was left unchanged.";
      }
      const payload = await response.json();
      const result = payload?.result;
      if (payload?.success !== true || !result) {
        saveRecoveryStatus({ kind: "unavailable" });
        return "The selected email analysis did not return details; its existing classification was left unchanged.";
      }
      if (activeUserIdRef.current !== userId) return "The active account changed; no cache was updated.";

      const newClassification = normalizeFinalClassification(result.classification);
      if (newClassification !== "Phishing") {
        saveRecoveryStatus({ kind: "classification_changed", latestClassification: newClassification });
        return `Fresh analysis returned ${newClassification}; the existing folder classification was preserved and its explanation was not replaced.`;
      }

      const explanation = buildPhishingExplanation(result);
      if (!savePhishingExplanationForUser(userId, emailId, explanation)) {
        return "The user-scoped cache entry changed before the explanation could be saved; no classification was changed.";
      }
      const update = (items: SelectedEmail[]) => items.map((item) =>
        item.id === emailId ? { ...item, phishingExplanation: explanation, phishingExplanationRecoveryStatus: undefined } : item
      );
      setClassifiedEmails((items) => update(items));
      setGmailEmails((items) => update(items));
      window.dispatchEvent(new Event("smartmail-classifications-updated"));
      return "Explanation recovered for this email. Its folder, read/unread state, and feedback were preserved.";
    } catch {
      saveRecoveryStatus({ kind: "unavailable" });
      return "Could not retrieve or analyse this email; its existing classification was left unchanged.";
    }
  };

  useEffect(() => {
    const userId = currentUser?.id;
    const showingPhishing = page === "SpamPhishing"
      || (page === "Dashboard" && dashboardView === "Phishing Emails");
    if (!userId || activeUserIdRef.current !== userId || !showingPhishing || !hasLoadedEmails) return;

    const pending = classifiedEmails.filter((email) =>
      email.classification === "Phishing"
      && !email.manualSafeOverride
      && email.classificationVersion === EMAIL_CACHE_VERSION
      && !email.phishingExplanation
      && !email.phishingExplanationRecoveryStatus
      && !phishingExplanationRecoveryRef.current.has(`${userId}:${email.id}`)
    );
    if (pending.length === 0) return;

    let cancelled = false;
    const recoverMissing = async () => {
      for (const email of pending) {
        if (cancelled || activeUserIdRef.current !== userId) return;
        phishingExplanationRecoveryRef.current.add(`${userId}:${email.id}`);
        await recoverPhishingExplanation(email.id);
      }
    };
    void recoverMissing();
    return () => { cancelled = true; };
  }, [page, dashboardView, currentUser?.id, classifiedEmails, hasLoadedEmails]);

  const loadClassifiedEmails = async (
    forceRefresh = false,
    retryPending = false,
    useCachedInboxOnly = false
  ): Promise<void> => {
    let userId = activeUserIdRef.current;

    if (!userId) {
      try {
        const authenticatedUser = await getAuthenticatedUser();
        activateUser(authenticatedUser);
        userId = authenticatedUser.id;
      } catch (error) {
        console.error("Could not identify the authenticated user:", error);
        setEmailError(
          error instanceof Error ? error.message : "Please sign in again."
        );
        return;
      }
    }

    if (!userId) {
      setEmailError("No authenticated user was found.");
      return;
    }

    const requestedUserId = userId;

    const cachedEmails = readCachedEmails(requestedUserId);
    const cacheVersion = readLocalStorageValue(getVersionKey(requestedUserId));
    const cacheIsCurrent = cacheVersion === EMAIL_CACHE_VERSION && cachedEmails.every((email) => email.classificationVersion === EMAIL_CACHE_VERSION || email.manualSafeOverride);
    if (cachedEmails.length > 0) {
      const cachedForDisplay = cacheIsCurrent
        ? cachedEmails
        : cachedEmails.map((email) =>
            email.manualSafeOverride || email.classificationVersion === EMAIL_CACHE_VERSION
              ? email
              : {
                  ...email,
                  status: "Unclassified" as const,
                  classification: "Pending" as const,
                  phishingStatus: "Unclassified" as const,
                  poc3Decision: "Unclassified" as const,
                  reviewRequired: false,
                  reviewReasons: [],
                }
          );
      setGmailEmails(cachedForDisplay);
      setClassifiedEmails(cachedForDisplay);
      setHasLoadedEmails(true);
      setIsLoadingEmails(false);
      setEmailError("");
    }
    if (!forceRefresh && cacheIsCurrent && cachedEmails.length > 0) {
      setGmailEmails(cachedEmails);
      setClassifiedEmails(cachedEmails);
      setHasLoadedEmails(true);
      setIsLoadingEmails(false);
      setEmailError("");
      const correctionsRequest = getValidatedFeedbackCorrections(requestedUserId);
      void correctionsRequest.then((corrections) => {
        if (
          activeUserIdRef.current !== requestedUserId
          || feedbackCorrectionsRef.current.get(requestedUserId) !== correctionsRequest
        ) return;
        const withValidatedInboxOverrides = applyValidatedInboxOverrides(
          cachedEmails,
          corrections,
        );
        const updated = withValidatedInboxOverrides.map((email) => {
          const correction = corrections.get(email.id);
          if (!correction || correction.classification_version !== EMAIL_CACHE_VERSION) return email;
          return {
            ...email,
            status: "Safe" as const,
            classification: "Safe" as const,
            classificationVersion: EMAIL_CACHE_VERSION,
            phishingStatus: "Legitimate" as const,
            reviewRequired: false,
            reviewReasons: [],
            phishingExplanation: undefined,
            phishingExplanationRecoveryStatus: undefined,
          };
        });
        const cacheStateChanged = updated.some((email, index) =>
          email.userInboxOverride !== cachedEmails[index]?.userInboxOverride
          || email.cachedUserInboxOverrideHint !== cachedEmails[index]?.cachedUserInboxOverrideHint
          || email.classification !== cachedEmails[index]?.classification
        );
        if (cacheStateChanged) {
          saveCachedEmails(requestedUserId, updated);
          setClassifiedEmails(updated);
          setGmailEmails(updated);
          try { localStorage.setItem(getCategoryRefreshKey(requestedUserId), EMAIL_CACHE_VERSION); } catch { /* best effort */ }
        }
        setFolderOverrideValidation({
          userId: requestedUserId,
          status: feedbackCorrectionsValidationRef.current.get(requestedUserId) ?? "failed",
        });
      });
      if (!metadataSyncStartedRef.current.has(requestedUserId)) {
        metadataSyncStartedRef.current.add(requestedUserId);
        window.setTimeout(() => {
          if (activeUserIdRef.current === requestedUserId) {
            void loadClassifiedEmails(true, false);
          }
        }, 0);
      }
      return;
    }
const existingPromise = classificationPromiseRef.current;

    if (
      existingPromise &&
      existingPromise.userId === requestedUserId
    ) {
      if (cachedEmails.length === 0) setIsLoadingEmails(true);

      try {
        const results = await existingPromise.promise;

        if (activeUserIdRef.current === requestedUserId) {
          setClassifiedEmails(results);
          setHasLoadedEmails(true);
        }
      } catch (error) {
        console.error(error);
      } finally {
        if (activeUserIdRef.current === requestedUserId) {
          setIsLoadingEmails(false);
        }
      }

      return;
    }

    if (cachedEmails.length === 0) setIsLoadingEmails(true);
    setEmailError("");

    const scanPromise = (async (): Promise<SelectedEmail[]> => {
      const freshEmails = useCachedInboxOnly
        ? readCachedEmails(requestedUserId)
        : await fetchGmailEmails(requestedUserId);

      if (activeUserIdRef.current !== requestedUserId) return [];

      let correctionsRequest = getValidatedFeedbackCorrections(requestedUserId);
      let validatedCorrections = await correctionsRequest;
      if (feedbackCorrectionsRef.current.get(requestedUserId) !== correctionsRequest) {
        correctionsRequest = feedbackCorrectionsRef.current.get(requestedUserId)
          ?? getValidatedFeedbackCorrections(requestedUserId);
        validatedCorrections = await correctionsRequest;
      }
      if (activeUserIdRef.current !== requestedUserId) return [];

      const cachedEmails = readCachedEmails(requestedUserId);

      try {
        const legacyCachesFound = LEGACY_CACHE_KEYS.filter((key) =>
          localStorage.getItem(key)
        );

        if (legacyCachesFound.length > 0) {
          console.info(
            "Old global classification caches were found and left untouched. " +
              "They are not being imported into the current user's cache:",
            legacyCachesFound
          );
        }
      } catch (error) {
        console.warn("Could not inspect legacy classification caches:", error);
      }

      const cachedById = new Map(
        cachedEmails.map((email) => [email.id, email])
      );
      const legacyManualOverridesById = new Map(
        readCachedEmails(requestedUserId, getPreviousEmailCacheKey(requestedUserId)).filter((email) => email.manualSafeOverride).map((email) => [email.id, email])
      );

      // Overlay only this authenticated user's cached decisions.
      const results: SelectedEmail[] = applyValidatedInboxOverrides(
        freshEmails.map((email) => {
        const correction = validatedCorrections.get(email.id);
        if (correction && correction.classification_version === EMAIL_CACHE_VERSION) {
          return {
            ...email,
            status: "Safe",
            classification: "Safe",
            classificationVersion: EMAIL_CACHE_VERSION,
            phishingStatus: "Legitimate",
            reviewRequired: false,
            reviewReasons: [],
            phishingExplanation: undefined,
            phishingExplanationRecoveryStatus: undefined,
          };
        }
        const cached = cachedById.get(email.id);
        const legacyManualOverride = legacyManualOverridesById.get(email.id);
        if (!cached && legacyManualOverride) return { ...email, status: "Safe", classification: "Safe", classificationVersion: EMAIL_CACHE_VERSION, phishingStatus: "Legitimate", manualSafeOverride: true, originalPhishingStatus: legacyManualOverride.originalPhishingStatus };
        if (!cached) return email;

        const cachedClassification = normalizeFinalClassification(cached.classification);
        const classification = cachedClassification === "Pending" ? normalizeFinalClassification(email.classification) : cachedClassification;
        return {
          ...email,
          status: statusForClassification(classification),
          classification,
          classificationVersion: cached.classificationVersion,
          phishingStatus: phishingStatusForClassification(classification),
          poc3Decision: normalizePhishingStatus(cached.poc3Decision),
          reviewRequired: classification === "Review",
          reviewReasons: cached.reviewReasons ?? [],
          phishingExplanation: cached.phishingExplanation,
          phishingExplanationRecoveryStatus: cached.phishingExplanationRecoveryStatus,
          manualSafeOverride: cached.manualSafeOverride === true,
          originalPhishingStatus: cached.originalPhishingStatus,
        };
        }),
        validatedCorrections,
      );

      if (activeUserIdRef.current !== requestedUserId) return [];

      setClassifiedEmails(results);
      setHasLoadedEmails(true);
      setFolderOverrideValidation({
        userId: requestedUserId,
        status: feedbackCorrectionsValidationRef.current.get(requestedUserId) ?? "failed",
      });

      const reviewPriorityTerms = [
        "account suspended",
        "account suspension",
        "account restricted",
        "account locked",
        "verify your account",
        "verify your identity",
        "verify your password",
        "confirm your password",
        "enter your password",
        "password required",
        "login credentials",
        "login details",
        "unusual login",
        "unusual activity",
        "security alert",
        "account recovery",
        "urgent verification",
        "payment verification",
        "sign in",
        "credential",
        "password",
        "verification",
        "suspended",
        "restricted",
        "locked",
        "account",
        "security",
        "urgent"
      ];

      const emailsToClassify = results
        .filter((email) => !email.manualSafeOverride && (email.classificationVersion !== EMAIL_CACHE_VERSION || (retryPending && normalizeFinalClassification(email.classification) === "Pending")))
        .map((email) => {
          const scanText = [
            email.subject,
            email.preview,
            email.sender,
            email.address
          ].join(" ").toLowerCase();

          const priority = reviewPriorityTerms.reduce(
            (score, term) =>
              score + (scanText.includes(term) ? 1 : 0),
            0
          );

          return { email, priority };
        })
        .sort(
          (a, b) =>
            b.priority - a.priority ||
            Number(b.email.phishingStatus === "Review") -
              Number(a.email.phishingStatus === "Review")
        )
        .map(({ email }) => email);

      const BODY_BATCH_SIZE = 20;
      const bodyMap: Record<string, unknown> = {};
      let bodyFetchStopped = false;
      let bodyFetchStopReason = "";

      for (
        let index = 0;
        index < emailsToClassify.length;
        index += BODY_BATCH_SIZE
      ) {
        if (activeUserIdRef.current !== requestedUserId) return [];

        const bodyBatch = emailsToClassify.slice(
          index,
          index + BODY_BATCH_SIZE
        );

        try {
          let bodyData: Record<string, unknown> | null = null;
          let lastBodyError: Error | null = null;
          for (let attempt = 0; attempt < 2 && !bodyData; attempt += 1) {
            if (activeUserIdRef.current !== requestedUserId) return [];
            const controller = createTrackedRequestController();
            const timeout = window.setTimeout(() => controller.abort(), 60_000);
            try {
              const bodyResponse = await fetch(
                `${API_BASE}/api/poc1/emails/batch-bodies`,
                {
                  method: "POST",
                  credentials: "include",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({
                    uids: bodyBatch.map((email) => email.id),
                    cache_only: useCachedInboxOnly,
                  }),
                  signal: controller.signal,
                }
              );

              if (!bodyResponse.ok) {
                lastBodyError = new Error(
                  `Batch body request failed: HTTP ${bodyResponse.status}.`
                );
                if (attempt === 0 && [429, 502, 503, 504].includes(bodyResponse.status)) {
                  await new Promise((resolve) => window.setTimeout(resolve, 500));
                  continue;
                }
                throw lastBodyError;
              }
              bodyData = await bodyResponse.json() as Record<string, unknown>;
            } catch (error) {
              lastBodyError = error instanceof Error ? error : new Error("Batch body request failed.");
              if (activeUserIdRef.current !== requestedUserId || attempt > 0) throw lastBodyError;
              await new Promise((resolve) => window.setTimeout(resolve, 500));
            } finally {
              window.clearTimeout(timeout);
              releaseTrackedRequestController(controller);
            }
          }

          if (activeUserIdRef.current !== requestedUserId) return [];
          if (!bodyData) throw lastBodyError ?? new Error("Batch body request failed.");

          if (activeUserIdRef.current !== requestedUserId) return [];

          if (
            bodyData?.success !== true ||
            !bodyData.bodies ||
            typeof bodyData.bodies !== "object"
          ) {
            throw new Error("Batch body endpoint returned invalid data.");
          }

          const bodyRecords = bodyData.bodies as Record<string, unknown>;
          Object.assign(bodyMap, bodyRecords);

          const usableBodiesInBatch = bodyBatch.filter((email) =>
            extractEmailBody(bodyRecords[email.id]).trim()
          ).length;

          console.info(
            `Gmail body batch for user ${requestedUserId}: ` +
              `${usableBodiesInBatch}/${bodyBatch.length} usable bodies.`
          );

          if (usableBodiesInBatch === 0) {
            bodyFetchStopped = true;
            bodyFetchStopReason =
              "The batch returned zero usable email bodies.";
            console.warn(
              `Skipping empty body batch for user ${requestedUserId}; continuing.`
            );
            continue;
          }
        } catch (error) {
          console.error(
            `Could not retrieve Gmail body batch starting at ${index}:`,
            error
          );

          bodyFetchStopped = true;
          bodyFetchStopReason =
            error instanceof Error
              ? error.message
              : "A body batch request failed.";

          continue;
        }
      }

      if (activeUserIdRef.current !== requestedUserId) return [];

      const emailsWithBodies: Array<{
        email: SelectedEmail;
        body: string;
      }> = [];

      let missingBodyCount = 0;

      for (const email of emailsToClassify) {
        const body = extractEmailBody(bodyMap[email.id]);

        if (body.trim()) {
          const bodyRecord = bodyMap[email.id] && typeof bodyMap[email.id] === "object"
            ? bodyMap[email.id] as Record<string, unknown>
            : {};
          const htmlBody = typeof bodyRecord.bodyHtml === "string" ? bodyRecord.bodyHtml : "";
          const headers = bodyRecord.headers && typeof bodyRecord.headers === "object"
            ? bodyRecord.headers as Record<string, string>
            : email.headers;
          emailsWithBodies.push({
            email: { ...email, html_body: htmlBody, headers },
            body,
          });
        } else {
          missingBodyCount += 1;
        }
      }

      const emailsWithBodyIds = new Set(emailsWithBodies.map(({ email }) => email.id));
      const bodylessIds = new Set(emailsToClassify.filter((email) => !emailsWithBodyIds.has(email.id)).map((email) => email.id));
      for (let index = 0; index < results.length; index += 1) {
        if (bodylessIds.has(results[index].id)) results[index] = { ...results[index], status: "Unclassified", classification: "Pending", classificationVersion: EMAIL_CACHE_VERSION, phishingStatus: "Unclassified", poc3Decision: "Unclassified", reviewRequired: false, reviewReasons: [] };
      }

      console.info(
        `Body retrieval summary for user ${requestedUserId}: ` +
          `${emailsWithBodies.length} usable bodies, ` +
          `${missingBodyCount} missing bodies` +
          (bodyFetchStopped
            ? ` (batch issue: ${bodyFetchStopReason})`
            : ".")
      );
      if (missingBodyCount > 0) {
        setBodyFetchNotice(
          `${missingBodyCount} message ${missingBodyCount === 1 ? "body is" : "bodies are"} pending background retrieval.`
        );
      } else {
        setBodyFetchNotice("");
      }

      // Only emails with real body content reach the models.
      const CLASSIFICATION_BATCH_SIZE = 10;
      let successfulAnalysisCount = 0;

      for (
        let index = 0;
        index < emailsWithBodies.length;
        index += CLASSIFICATION_BATCH_SIZE
      ) {
        if (activeUserIdRef.current !== requestedUserId) return [];

        const batch = emailsWithBodies.slice(
          index,
          index + CLASSIFICATION_BATCH_SIZE
        );

        const batchResults = await Promise.all(
          batch.map(({ email, body }) =>
            classifyEmail(email, body, requestedUserId)
          )
        );
        successfulAnalysisCount += batchResults.filter((email) => normalizeFinalClassification(email.classification) !== "Pending").length;

        if (activeUserIdRef.current !== requestedUserId) return [];

        const updatedById = new Map(
          batchResults.map((email) => [email.id, email])
        );

        // Merge results by stable Gmail ID, not array position.
        for (let i = 0; i < results.length; i += 1) {
          const updated = updatedById.get(results[i].id);

          if (updated) {
            results[i] = {
              ...updated,
              userInboxOverride: results[i].userInboxOverride === true,
              cachedUserInboxOverrideHint: false,
            };
          }
        }

        saveCachedEmails(requestedUserId, results);
        setClassifiedEmails([...results]);
      }

      if (activeUserIdRef.current !== requestedUserId) return [];

      saveCachedEmails(requestedUserId, results);
      setClassifiedEmails(results);
      setHasLoadedEmails(true);

      // The compact scan-summary key is write-only; the authoritative
      // account-scoped classification cache is saved above. Avoid duplicating
      // hundreds of records in localStorage and exhausting browser quota.
      if (successfulAnalysisCount > 0) {
        try { localStorage.setItem(getCategoryRefreshKey(requestedUserId), EMAIL_CACHE_VERSION); } catch (error) { console.warn("Could not queue account-scoped category refresh:", error); }
        window.dispatchEvent(new CustomEvent("smartmail-classification-reanalysis-complete", { detail: { userId: requestedUserId, cacheVersion: EMAIL_CACHE_VERSION } }));
      }

      return results;
    })();

    const promiseEntry = {
      userId: requestedUserId,
      promise: scanPromise,
    };

    classificationPromiseRef.current = promiseEntry;

    try {
      const results = await scanPromise;

      if (activeUserIdRef.current === requestedUserId) {
        setClassifiedEmails(results);
        setHasLoadedEmails(true);
      }
    } catch (error) {
      if (activeUserIdRef.current === requestedUserId) {
        console.error("Dashboard email loading failed:", error);
        setEmailError(
          error instanceof Error
            ? error.message
            : "Unable to load your emails."
        );
      }
    } finally {
      if (classificationPromiseRef.current === promiseEntry) {
        classificationPromiseRef.current = null;
      }

      if (activeUserIdRef.current === requestedUserId) {
        setIsLoadingEmails(false);
      }
    }
  };

  loadClassifiedEmailsRef.current = loadClassifiedEmails;

  const handleRetryMissingBodies = async () => {
    const userId = activeUserIdRef.current;
    if (!userId || isRetryingBodies) return;
    setIsRetryingBodies(true);
    try {
      const response = await fetch(`${API_BASE}/api/poc1/emails/body-retry`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      if (!response.ok) throw new Error(`Retry request failed (${response.status}).`);
      if (activeUserIdRef.current !== userId) return;
      const data = await response.json() as { body_progress?: { status?: string; missing_body_count?: number } };
      const remaining = Number(data.body_progress?.missing_body_count ?? 0);
      if (data.body_progress?.status === "authorization_required") {
        setBodyFetchNotice("Reconnect Gmail, then retry retrieving the remaining message bodies.");
        setBodyRetryAvailable(true);
        return;
      }
      setBodyRetryAvailable(false);
      setBodyRetryGeneration((value) => value + 1);
      setBodyFetchNotice(
        remaining > 0
          ? `${remaining} message bodies remain pending; background retrieval has resumed.`
          : "No message bodies are pending retrieval."
      );
    } catch (error) {
      if (activeUserIdRef.current === userId) {
        setBodyFetchNotice(error instanceof Error ? error.message : "Could not retry missing bodies.");
      }
    } finally {
      if (activeUserIdRef.current === userId) setIsRetryingBodies(false);
    }
  };

  useEffect(() => {
    const userId = currentUser?.id;
    if (!userId || !hasLoadedEmails) return;

    let cancelled = false;
    let timer: number | null = null;
    let timeout: number | null = null;
    let controller: AbortController | null = null;
    let backoffIndex = 0;

    const poll = async () => {
      if (cancelled || activeUserIdRef.current !== userId) return;
      controller = new AbortController();
      timeout = window.setTimeout(() => controller?.abort(), 20_000);
      try {
        const response = await fetch(`${API_BASE}/api/poc1/emails/body-progress`, {
          method: "GET",
          credentials: "include",
          signal: controller.signal,
        });
        if (response.status === 401) {
          setBodyFetchNotice("Sign in again to continue retrieving message bodies.");
          setBodyRetryAvailable(false);
          return;
        }
        if (!response.ok) throw new Error(`Body progress request failed (${response.status}).`);
        const data = await response.json() as {
          body_progress?: {
            status?: string;
            total_count?: number;
            cached_body_count?: number;
            missing_body_count?: number;
            next_retry_at?: number | null;
            failure_code?: string | null;
          };
        };
        if (cancelled || activeUserIdRef.current !== userId) return;
        const progress = data.body_progress;
        if (!progress) throw new Error("Body progress response is incomplete.");
        const cachedCount = Number(progress.cached_body_count ?? 0);
        const previousCount = bodyCacheCountsRef.current.get(userId);
        bodyCacheCountsRef.current.set(userId, cachedCount);
        const bodyCacheAdvanced = previousCount !== undefined && cachedCount > previousCount;
        const firstProgressAlreadyHasBodies = previousCount === undefined
          && cachedCount > 0
          && feedbackCorrectionsValidationRef.current.get(userId) === "pending";
        if (bodyCacheAdvanced) {
          window.dispatchEvent(new CustomEvent("smartmail-body-cache-advanced", {
            detail: { userId },
          }));
        }
        if (bodyCacheAdvanced || firstProgressAlreadyHasBodies) {
          // Revalidate persisted overrides only after the continuation has
          // committed new account-scoped bodies. The backend remains the
          // authority and checks the saved fingerprint before returning any.
          setFolderOverrideValidation({ userId, status: "pending" });
          setClassifiedEmails((items) => items.map((email) =>
            email.userInboxOverride ? { ...email, userInboxOverride: false } : email
          ));
          setGmailEmails((items) => items.map((email) =>
            email.userInboxOverride ? { ...email, userInboxOverride: false } : email
          ));
          feedbackCorrectionsRef.current.delete(userId);
          const correctionsRequest = getValidatedFeedbackCorrections(userId);
          void correctionsRequest.then((corrections) => {
            if (
              activeUserIdRef.current !== userId
              || feedbackCorrectionsRef.current.get(userId) !== correctionsRequest
            ) return;
            corrections.forEach((correction, emailId) => {
              if (correction.folder_override === "INBOX") {
                applyValidatedInboxOverride(emailId, userId);
              } else if (
                correction.classification === "Safe"
                && typeof correction.classification_version === "string"
              ) {
                applyValidatedSafeCorrection(
                  emailId,
                  correction.classification_version,
                  userId,
                );
              }
            });
            setFolderOverrideValidation({
              userId,
              status: feedbackCorrectionsValidationRef.current.get(userId) ?? "failed",
            });
          });
        }
        const pendingClassification = readCachedEmails(userId).some((email) =>
          email.classification === "Pending"
          || email.classificationVersion !== EMAIL_CACHE_VERSION
        );
        if ((previousCount === undefined || cachedCount > previousCount) && pendingClassification) {
          void loadClassifiedEmailsRef.current?.(true, true, true);
        }

        const total = Number(progress.total_count ?? 0);
        const missing = Number(progress.missing_body_count ?? 0);
        if (progress.status === "authorization_required") {
          setBodyFetchNotice("Reconnect Gmail, then retry retrieving the remaining message bodies.");
          setBodyRetryAvailable(true);
          return;
        }
        if (progress.status === "failed") {
          setBodyFetchNotice(`${missing} message ${missing === 1 ? "body remains" : "bodies remain"} Pending after automatic retries.`);
          setBodyRetryAvailable(missing > 0);
          return;
        }
        if (progress.status === "complete" || missing === 0) {
          setBodyFetchNotice("");
          setBodyRetryAvailable(false);
          return;
        }

        setBodyRetryAvailable(false);
        setBodyFetchNotice(
          `Message bodies cached: ${cachedCount} of ${total}. ${missing} remain Pending.`
        );
        const nextRetryMs = typeof progress.next_retry_at === "number"
          ? Math.max(1000, progress.next_retry_at * 1000 - Date.now())
          : [1000, 2000, 4000, 8000, 15000][Math.min(backoffIndex, 4)];
        backoffIndex = Math.min(backoffIndex + 1, 4);
        timer = window.setTimeout(poll, Math.min(30_000, nextRetryMs));
      } catch (error) {
        if (!cancelled && activeUserIdRef.current === userId) {
          setBodyFetchNotice("Body retrieval status is temporarily unavailable; checking again.");
          timer = window.setTimeout(poll, [1000, 2000, 4000, 8000, 15000][Math.min(backoffIndex++, 4)]);
        }
      } finally {
        if (timeout !== null) window.clearTimeout(timeout);
      }
    };

    void poll();
    return () => {
      cancelled = true;
      controller?.abort();
      if (timer !== null) window.clearTimeout(timer);
      if (timeout !== null) window.clearTimeout(timeout);
    };
  }, [currentUser?.id, hasLoadedEmails, bodyRetryGeneration]);

  const loadNotifications = async () => {
    setPage("Notifications");
    setDashboardView("Notifications");
    setShowAccountMenu(false);
    setIsLoadingNotifications(true);
    setNotificationError("");

    try {
      await loadClassifiedEmails();
    } catch (error) {
      setNotificationError(
        error instanceof Error
          ? error.message
          : "Unable to load notifications."
      );
    } finally {
      setIsLoadingNotifications(false);
    }
  };

  const handleGlobalRefresh = () => {
    if (page === "Notifications") {
      void loadNotifications();
    } else {
      void loadClassifiedEmails(true, true);
    }
  };

  useEffect(() => {
    const handleLoginSuccess = async () => {
      try {
        const authenticatedUser = await getAuthenticatedUser();

        activateUser(authenticatedUser);

        setPage("Dashboard");
        setDashboardView("Dashboard");
        setSelectedRecentEmail(null);
        setShowAccountMenu(false);

        await loadClassifiedEmails();
      } catch (error) {
        console.error(
          "Could not initialize the logged-in account:",
          error
        );

        clearActiveUser();
        setPage("Login");
      }
    };

    window.addEventListener("smartmail-login-success", handleLoginSuccess);

    return () => {
      window.removeEventListener(
        "smartmail-login-success",
        handleLoginSuccess
      );
    };
  }, []);

  const goDashboard = () => {
    setPage("Dashboard");
    setDashboardView("Dashboard");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);
  };

  const openInbox = () => {
    setPage("Inbox");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);

    if (!hasLoadedEmails) void loadClassifiedEmails();
  };
  useEffect(() => {
    const handleFeedbackNavigation = () => {
      openInbox();
    };

    window.addEventListener("phishsense-open-inbox", handleFeedbackNavigation);

    return () => {
      window.removeEventListener("phishsense-open-inbox", handleFeedbackNavigation);
    };
  }, [hasLoadedEmails]);

  const openEmailDetection = () => {
    setPage("EmailDetection");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);
    if (!hasLoadedEmails) void loadClassifiedEmails();
  };

  const openCategories = () => {
    setPage("Categories");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);
  };

  const openSpamPhishing = () => {
    setPage("SpamPhishing");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);
    if (!hasLoadedEmails) void loadClassifiedEmails();
  };

  const openReview = () => {
    setPage("Review");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);

    if (!hasLoadedEmails) void loadClassifiedEmails();
  };

  const openSettings = () => {
    setPage("Settings");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);
  };

  const openRecentEmail = (email: SelectedEmail, sourcePage: string = page) => {
    const correctedEmail: SelectedEmail = {
      ...email,
      phishingStatus: phishingStatusForClassification(normalizeFinalClassification(email.classification)),
      classification: normalizeFinalClassification(email.classification),
      poc3Decision: email.poc3Decision ?? "Unclassified",
    };

    setPreviousPage(sourcePage);
    setSelectedRecentEmail(correctedEmail);
    setPage("RecentEmail");
    setShowAccountMenu(false);
  };

  const openSharedInboxEmail = async (
    email: SelectedEmail
  ): Promise<SelectedEmail> => {
    const userId = activeUserIdRef.current;

    if (!userId) {
      throw new Error("Please sign in again to open this email.");
    }

    const fullEmail = await fetchEmailDetails(email, userId);

    if (activeUserIdRef.current !== userId) {
      throw new Error("The active account changed. Please try again.");
    }

    const correctedEmail: SelectedEmail = {
      ...fullEmail,
      status: email.status,
      phishingStatus: phishingStatusForClassification(normalizeFinalClassification(email.classification)),
      classification: normalizeFinalClassification(email.classification),
      poc3Decision: email.poc3Decision ?? "Unclassified",
      reviewRequired: email.classification === "Review",
      reviewReasons: email.reviewReasons ?? [],
      userInboxOverride: email.userInboxOverride,
      phishingExplanation: email.phishingExplanation,
      phishingExplanationRecoveryStatus: email.phishingExplanationRecoveryStatus,
    };

    setPreviousPage("Inbox");
    setSelectedRecentEmail(correctedEmail);
    setPage("RecentEmail");

    return correctedEmail;
  };

  const openDashboardView = (view: DashboardView) => {
    setDashboardView(view);
    setPage("Dashboard");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);

    if (
      view === "Total Emails" ||
      view === "Safe Emails" ||
      view === "Spam Emails" ||
      view === "Phishing Emails"
    ) {
      void loadClassifiedEmails();
    }
  };

  useEffect(() => {
    const handleOpenNotifications = () => {
      void loadNotifications();
    };

    const handleOpenProfile = () => {
      setPage("Dashboard");
      setDashboardView("Profile");
      setSelectedRecentEmail(null);
      setShowAccountMenu(false);
    };

    window.addEventListener("open-notifications", handleOpenNotifications);
    window.addEventListener("open-profile", handleOpenProfile);

    return () => {
      window.removeEventListener(
        "open-notifications",
        handleOpenNotifications
      );
      window.removeEventListener("open-profile", handleOpenProfile);
    };
  }, []);

  const handleNavKeyDown = (
    event: KeyboardEvent<HTMLDivElement>,
    action: () => void
  ) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      action();
    }
  };

  const getFilteredEmails = () => {
    if (dashboardView === "Safe Emails") return classifiedEmails.filter((email) => email.classification === "Safe");
    if (dashboardView === "Spam Emails") return classifiedEmails.filter((email) => email.classification === "Spam");
    if (dashboardView === "Phishing Emails") return classifiedEmails.filter(isActivePhishingEmail);
    return classifiedEmails;
  };

  const [unreadNotificationCount, setUnreadNotificationCount] = useState(0);
  const unreadCount = unreadNotificationCount;
  const reviewEmails: SelectedEmail[] = classifiedEmails.filter((email) => email.classification === "Review");
  const safeCount = classifiedEmails.filter((email) => email.classification === "Safe").length;
  const spamCount = classifiedEmails.filter((email) => email.classification === "Spam").length;
  const activeOverrideValidationStatus: InboxOverrideValidationStatus =
    currentUser && folderOverrideValidation.userId === currentUser.id
      ? folderOverrideValidation.status
      : "pending";
  const phishingCount = getFinalPhishingCount(
    classifiedEmails,
    activeOverrideValidationStatus,
  );

  const displayName =
    currentUser?.name || currentUser?.email || "Account";

  const displayRole = currentUser?.role || "User";

  const initials =
    displayName
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((part) => part.charAt(0).toUpperCase())
      .join("") || "U";

  const renderSidebar = (activePage: string) => (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-icon">
          <ShieldCheck size={22} />
        </div>
        <div className="brand-text">
          <h2>PhishSense</h2>
          <span>SECURITY</span>
        </div>
      </div>

      <nav className="sidebar-nav">
        <div
          className={"nav-item " + (activePage === "Dashboard" ? "active" : "")}
          onClick={goDashboard}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, goDashboard)}
        >
          <LayoutDashboard size={18} />
          <span>Dashboard</span>
        </div>

        <div
          className={"nav-item " + (activePage === "Inbox" ? "active" : "")}
          onClick={openInbox}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, openInbox)}
        >
          <InboxIcon size={18} />
          <span>Inbox</span>
        </div>

        <div
          className={
            "nav-item " + (activePage === "EmailDetection" ? "active" : "")
          }
          onClick={openEmailDetection}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, openEmailDetection)}
        >
          <ShieldCheck size={18} />
          <span>Email Detection</span>
        </div>

        <div
          className={
            "nav-item " + (activePage === "Categories" ? "active" : "")
          }
          onClick={openCategories}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, openCategories)}
        >
          <FolderOpen size={18} />
          <span>Categories</span>
        </div>

        <div
          className={
            "nav-item " + (activePage === "SpamPhishing" ? "active" : "")
          }
          onClick={openSpamPhishing}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, openSpamPhishing)}
        >
          <ShieldAlert size={18} />
          <span>Spam / Phishing</span>
        </div>

        <div
          className={"nav-item " + (activePage === "Review" ? "active" : "")}
          onClick={openReview}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, openReview)}
        >
          <ClipboardCheck size={18} />
          <span>Review</span>
        </div>

        <div
          className={
            "nav-item " + (activePage === "Settings" ? "active" : "")
          }
          onClick={openSettings}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, openSettings)}
        >
          <Settings size={18} />
          <span>PhishSense Settings</span>
        </div>
      </nav>

      <div className="threat-engine">
        <div className="engine-heading">
          <ShieldCheck size={15} />
          <span>AI THREAT ENGINE</span>
        </div>
        <div className="engine-status">
          <span className="online-dot"></span>
          <span>Monitoring emails</span>
        </div>
        <div className="online-status">ENGINE ONLINE</div>
      </div>
    </aside>
  );

  const renderTopBar = (title: string) => (
    <header className="top-bar">
      <div className="page-title">
        <span>{title}</span>
        {(inboxMetadataNotice || bodyFetchNotice || (
          inboxMetadataProgress && inboxMetadataProgress.status !== "complete"
        )) && (
          <div>
          <small
            role="status"
            aria-live="polite"
            style={{
              display: "block",
              marginTop: "3px",
              color: inboxMetadataProgress?.status === "failed" || inboxMetadataProgress?.status === "paused" || inboxMetadataProgress?.status === "unavailable"
                ? "#b45309"
                : "var(--text-secondary, #6b7280)",
              fontSize: "12px",
              fontWeight: 500,
            }}
          >
            {inboxMetadataNotice || bodyFetchNotice || (
              inboxMetadataProgress?.total === null
                ? "Checking Gmail inbox metadata…"
                : inboxMetadataProgress?.status === "failed" || inboxMetadataProgress?.status === "paused" || inboxMetadataProgress?.status === "unavailable"
                  ? `Inbox partially loaded: ${inboxMetadataProgress?.fetched} of ${inboxMetadataProgress?.total} messages. Refresh to retry.`
                  : `Loading inbox details: ${inboxMetadataProgress?.fetched} of ${inboxMetadataProgress?.total} messages.`
            )}
          </small>
          {bodyRetryAvailable && (
            <button
              type="button"
              onClick={() => void handleRetryMissingBodies()}
              disabled={isRetryingBodies}
              style={{ marginTop: 4, fontSize: 12 }}
            >
              {isRetryingBodies ? "Retrying…" : "Retry missing bodies"}
            </button>
          )}
          </div>
        )}
      </div>

      <div className="top-actions">
        <button
          type="button"
          onClick={handleGlobalRefresh}
          disabled={isLoadingEmails || isLoadingNotifications}
          title="Refresh emails"
          aria-label="Refresh emails"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            width: "40px",
            height: "40px",
            minWidth: "40px",
            padding: 0,
            marginRight: "8px",
            border: "1px solid #8b5cf6",
            borderRadius: "10px",
            backgroundColor: "#7c3aed",
            color: "#ffffff",
            cursor:
              isLoadingEmails || isLoadingNotifications
                ? "not-allowed"
                : "pointer",
            opacity:
              isLoadingEmails || isLoadingNotifications ? 0.6 : 1,
            boxShadow: "0 3px 10px rgba(124, 58, 237, 0.3)",
            transition: "all 0.2s ease",
          }}
        >
          <RefreshCw size={19} strokeWidth={2.5} />
        </button>

        <button
          className="notification"
          onClick={loadNotifications}
          title="Open notifications"
          type="button"
        >
          <Bell size={18} />
          {unreadCount > 0 && (
            <span className="notification-count">
              {unreadCount > 99 ? "99+" : unreadCount}
            </span>
          )}
        </button>

        <div style={{ position: "relative" }}>
          <button
            className="profile"
            onClick={() => setShowAccountMenu((previous) => !previous)}
            title="Open account menu"
            type="button"
          >
            <div className="profile-avatar">{initials}</div>
            <div className="profile-info">
              <strong>{displayName}</strong>
              <span>{displayRole}</span>
            </div>
          </button>

          {showAccountMenu && (
            <div
              style={{
                position: "absolute",
                top: "calc(100% + 8px)",
                right: 0,
                width: "250px",
                background: "var(--card-bg, #ffffff)",
                color: "var(--text-primary, #111827)",
                border: "1px solid var(--border-color, #e5e7eb)",
                borderRadius: "12px",
                boxShadow: "0 10px 25px rgba(0,0,0,0.12)",
                padding: "8px",
                zIndex: 1000,
              }}
            >
              <div style={{ padding: "10px 12px" }}>
                <strong
                  style={{
                    display: "block",
                    fontSize: "14px",
                    overflowWrap: "anywhere",
                  }}
                >
                  {displayName}
                </strong>

                <span
                  style={{
                    fontSize: "12px",
                    color: "var(--text-secondary, #6b7280)",
                    overflowWrap: "anywhere",
                  }}
                >
                  {currentUser?.email || displayRole}
                </span>
              </div>

              <button
                type="button"
                onClick={() => {
                  clearActiveUser();
                  setPage("Login");
                }}
                style={{
                  width: "100%",
                  border: "none",
                  background: "transparent",
                  color: "inherit",
                  textAlign: "left",
                  padding: "10px 12px",
                  borderRadius: "8px",
                  cursor: "pointer",
                  fontSize: "14px",
                }}
              >
                + Add another account
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );

  if (page === "Login") {
    return <LoginApp />;
  }

  if (page === "Notifications") {
    return (
      <div className="app">
        {renderSidebar("Dashboard")}
        <main className="main-content">
          {renderTopBar("Notifications")}
          <Suspense fallback={<section className="dashboard-detail-page" role="status">Loading notifications…</section>}>
            <NotificationsPage
              emails={classifiedEmails}
              userId={currentUser?.id ?? ""}
              isDarkMode={isDarkMode}
              isLoading={isLoadingNotifications}
              error={notificationError}
              onOpenEmail={openRecentEmail}
              onUnreadCountChange={setUnreadNotificationCount}
            />
          </Suspense>
        </main>
      </div>
    );
  }
  if (page === "RecentEmail" && selectedRecentEmail) {
    return (
      <div className="app">
        {renderSidebar(
          previousPage === "Review" ? "Review" : previousPage
        )}

        <main className="main-content">
          {renderTopBar("Email Details")}

          <section className="dashboard-detail-page">
            <div className="dashboard-detail-card">
              <button
                className="back-dashboard-btn"
                onClick={() => {
                  if (previousPage === "Review") {
                    setPage("Review");
                  } else if (
                    previousPage === "Notifications" ||
                    dashboardView === "Notifications"
                  ) {
                    setPage("Notifications");
                  } else if (previousPage === "Inbox") {
                    setPage("Inbox");
                  } else if (previousPage === "SpamPhishing") {
                    setPage("SpamPhishing");
                  } else {
                    goDashboard();
                  }
                }}
                type="button"
              >
                <ChevronRight
                  size={16}
                  style={{ transform: "rotate(180deg)" }}
                />
                Back
              </button>

              <div className="email-detail-header">
                <div className="detail-avatar">
                  {selectedRecentEmail.sender.charAt(0)}
                </div>

                <div className="detail-sender">
                  <h2>{selectedRecentEmail.sender}</h2>
                  <span>{selectedRecentEmail.address}</span>
                </div>

                <span className={`inbox-status ${(selectedRecentEmail.classification ?? "Pending").toLowerCase()}`}>
                  {selectedRecentEmail.classification === "Safe" ? <ShieldCheck size={13} /> :
                    selectedRecentEmail.classification === "Spam" || selectedRecentEmail.classification === "Phishing" || selectedRecentEmail.classification === "Review" ? <AlertTriangle size={13} /> : null}
                  {selectedRecentEmail.classification ?? "Analysis pending"}
                </span>
              </div>

              <div className="email-detail-content">
                <h2>{selectedRecentEmail.subject}</h2>

                {selectedRecentEmail.classification === "Phishing" && (
                  <PhishingWarningBanner
                    explanation={selectedRecentEmail.phishingExplanation}
                    recoveryStatus={selectedRecentEmail.phishingExplanationRecoveryStatus}
                  />
                )}

                {selectedRecentEmail.classification === "Review" && (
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
                      border: "1px solid #facc15",
                      borderRadius: "10px",
                      background: "#fefce8",
                      color: "#854d0e",
                      fontSize: "14px",
                    }}
                  >
                    <AlertTriangle size={19} style={{ flex: "0 0 auto", marginTop: 1 }} />
                    <div>
                      <div style={{ fontWeight: 700 }}>Manual Review Required</div>
                      {userFriendlyReviewExplanation(selectedRecentEmail.reviewReasons) && (
                        <div style={{ marginTop: "4px", fontWeight: 500 }}>
                          {userFriendlyReviewExplanation(selectedRecentEmail.reviewReasons)}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                <p className="detail-time">{selectedRecentEmail.time}</p>
                <div className="detail-divider"></div>
                <p className="detail-body">
                  {selectedRecentEmail.body ?? selectedRecentEmail.preview}
                </p>
              </div>
            </div>
          </section>
        </main>
      </div>
    );
  }

  if (page === "Review") {
    return (
      <div className="app">
        {renderSidebar("Review")}

        <main className="main-content">
          {renderTopBar("Review")}

          <section
            className="dashboard-detail-page"
            style={{ padding: "28px" }}
          >
            <div
              className="dashboard-detail-card"
              style={{ width: "100%", maxWidth: "none" }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: "16px",
                  flexWrap: "wrap",
                  marginBottom: "22px",
                }}
              >
                <div>
                  <h1 style={{ marginBottom: "7px" }}>
                    Emails Requiring Review
                  </h1>
                  
                </div>

                <div
                  style={{
                    padding: "10px 16px",
                    borderRadius: "10px",
                    background: "rgba(245, 158, 11, 0.12)",
                    color: "#b45309",
                    fontWeight: 700,
                    fontSize: "14px",
                  }}
                >
                  {reviewEmails.length} Gmail review email(s)
                </div>
              </div>

              

              <div
                style={{
                  borderTop: "1px solid var(--border-color, #e5e7eb)",
                  paddingTop: "24px",
                }}
              >
                <div style={{ marginBottom: "14px" }}>
                  <h2 style={{ margin: 0, fontSize: "19px" }}>
                    Your Gmail Review Emails
                  </h2>
                  <p style={{ margin: "5px 0 0", fontSize: "13px" }}>

                  </p>
                </div>

                {isLoadingEmails && (
                  <div style={{ padding: "24px", textAlign: "center" }}>
                    <Loader2 size={23} />
                    <p>Loading your Gmail review emails...</p>
                  </div>
                )}

                {emailError && (
                  <p style={{ color: "#dc2626" }}>{emailError}</p>
                )}

                {!isLoadingEmails &&
                  !emailError &&
                  reviewEmails.length === 0 && (
                    <div
                      style={{
                        padding: "25px",
                        border: "1px dashed var(--border-color, #d1d5db)",
                        borderRadius: "10px",
                        textAlign: "center",
                      }}
                    >
                      <ClipboardCheck
                        size={27}
                        style={{
                          marginBottom: "8px",
                          color: "#b45309",
                        }}
                      />
                      <p style={{ margin: 0, fontWeight: 600 }}>
                        No Gmail emails currently require review.
                      </p>
                      <p
                        style={{
                          margin: "6px 0 0",
                          fontSize: "13px",
                          color: "var(--text-secondary, #6b7280)",
                        }}
                      >
                        When POC3 classifies a Gmail message as Review, it will
                        appear here.
                      </p>
                    </div>
                  )}
{!isLoadingEmails &&
                  !emailError &&
                  reviewEmails.map((email) => (
                    <button
                      className="email-item"
                      key={email.id}
                      onClick={() => openRecentEmail(email, "Review")}
                      type="button"
                      style={{
                        width: "100%",
                        textAlign: "left",
                        cursor: "pointer",
                      }}
                    >
                      <div className="email-avatar">
                        <Mail size={17} />
                      </div>

                      <div className="email-content">
                        <strong>{email.sender}</strong>
                        <span>{email.subject}</span>
                        <small>{email.preview}</small>
                      </div>

                      <span
                        style={{
                          padding: "5px 9px",
                          borderRadius: "7px",
                          background: "rgba(245, 158, 11, 0.14)",
                          color: "#b45309",
                          fontSize: "12px",
                          fontWeight: 700,
                        }}
                      >
                        <AlertTriangle
                          size={12}
                          style={{
                            display: "inline",
                            verticalAlign: "middle",
                            marginRight: "4px",
                          }}
                        />
                        Review
                      </span>

                      <div className="email-time">{email.time}</div>
                    </button>
                  ))}
              </div>
            </div>
          </section>
        </main>
      </div>
    );
  }

  if (page === "EmailDetection") {
    return (
      <div className="app">
        {renderSidebar("EmailDetection")}
        <main className="main-content">
          {renderTopBar("Email Detection")}
          <Suspense fallback={<section className="dashboard-detail-page" role="status">Loading email detection…</section>}>
            <EmailDetection
              emails={classifiedEmails}
              emailsLoaded={hasLoadedEmails}
              emailsError={emailError}
              onOpenLogin={signOutToLogin}
              onScanComplete={(email, result) => {
              const userId = activeUserIdRef.current;

              if (!userId) {
                console.error("Cannot save manual scan result: no active user.");
                return;
              }

              const existing = classifiedEmails.find(
                (item) => item.id === email.id
              );

              const activeDecision = normalizePhishingStatus(result.label);
              const finalClassification = normalizeFinalClassification(result.finalClassification);

              const updatedEmail: SelectedEmail = {
                ...existing,
                id: email.id,
                sender: email.sender,
                address: email.address || email.sender,
                subject: email.subject,
                preview: String(email.body || "").slice(0, 160),
                time: existing?.time || email.date,
                unread: existing?.unread ?? email.unread,
                status: statusForClassification(finalClassification),
                phishingStatus: phishingStatusForClassification(finalClassification),
                poc3Decision: activeDecision,
                reviewRequired: finalClassification === "Review",
                reviewReasons: finalClassification === "Review" ? result.reviewReasons : [],
                classification: finalClassification,
                body: email.body,
              };

              const updated = [
                ...classifiedEmails.filter((item) => item.id !== email.id),
                updatedEmail,
              ];

              setClassifiedEmails(updated);
              saveCachedEmails(userId, updated);

              console.info("Manual scan result saved:", {
                emailId: email.id,
                decision: finalClassification,
                reviewRequired: finalClassification === "Review",
              });
              }}
            />
          </Suspense>
        </main>
      </div>
    );
  }

  if (page === "Categories") {
    return (
      <div className="app">
        {renderSidebar("Categories")}
        <main className="main-content">
          {renderTopBar("Categories")}
          <Suspense fallback={<section className="dashboard-detail-page" role="status">Loading categories…</section>}>
            <Categories key={currentUser?.id ?? ""} userId={currentUser?.id ?? ""} classifiedEmails={classifiedEmails as POC4SourceEmail[]} />
          </Suspense>
        </main>
      </div>
    );
  }

  if (page === "SpamPhishing") {
    return (
      <div className="app">
        {renderSidebar("SpamPhishing")}
        <main className="main-content">
          {renderTopBar("Spam / Phishing")}
          <Suspense fallback={<section className="dashboard-detail-page" role="status">Loading threat queue…</section>}>
            <SpamPhishing
              userId={currentUser?.id}
              emails={classifiedEmails}
              emailsLoaded={hasLoadedEmails}
              overrideValidationStatus={activeOverrideValidationStatus}
              classificationVersion={EMAIL_CACHE_VERSION}
              onFeedbackSubmitted={(result, responseUserId) => {
                const correction = result?.correction;
                if (correction?.applied === true
                    && typeof correction.email_id === "string"
                    && correction.folder_override === "INBOX"
                    && typeof responseUserId === "string") {
                  applyValidatedInboxOverride(correction.email_id, responseUserId);
                } else if (correction?.applied === true
                    && typeof correction.email_id === "string"
                    && correction.classification === "Safe"
                    && typeof correction.classification_version === "string"
                    && typeof responseUserId === "string") {
                  applyValidatedSafeCorrection(
                    correction.email_id,
                    correction.classification_version,
                    responseUserId,
                  );
                }
              }}
            />
          </Suspense>
        </main>
      </div>
    );
  }

  if (page === "Settings") {
    return (
      <div className="app">
        {renderSidebar("Settings")}
        <main className="main-content">
          {renderTopBar("PhishSense Settings")}
          <Suspense fallback={<section className="dashboard-detail-page" role="status">Loading settings…</section>}>
            <SettingsPage
              onSignOut={signOutToLogin}
              isDarkMode={isDarkMode}
              onToggleDarkMode={() =>
                setIsDarkMode((previous) => !previous)
              }
            />
          </Suspense>
        </main>
      </div>
    );
  }

  if (page === "Inbox") {
    return (
      <div className="app">
        {renderSidebar("Inbox")}
        <main className="main-content">
          {renderTopBar("Inbox")}
          <Suspense fallback={<section className="dashboard-detail-page" role="status">Loading inbox…</section>}>
            <Inbox
              userId={currentUser?.id}
              emails={classifiedEmails}
              loading={isLoadingEmails}
              error={emailError}
              overrideValidationStatus={activeOverrideValidationStatus}
              onRefresh={() => loadClassifiedEmails(true, true)}
              onOpenEmail={openSharedInboxEmail}
            />
          </Suspense>
        </main>
      </div>
    );
  }

  const filteredEmails = getFilteredEmails();

  return (
    <div className="app">
      {renderSidebar("Dashboard")}

      <main className="main-content">
        {renderTopBar(
          dashboardView === "Dashboard" ? "Dashboard" : dashboardView
        )}

        {dashboardView === "Dashboard" && (
          <>
            <section className="welcome-section">
              <div>
                <h1>Welcome back!</h1>
                <p>
                  Here's what's happening with your email security today.
                </p>
              </div>

              <button
                className="check-email-btn"
                onClick={openInbox}
                type="button"
              >
                <Mail size={16} />
                Check Emails
              </button>
            </section>

            <section className="stats-grid">
              <button
                className="stat-card"
                onClick={() => openDashboardView("Total Emails")}
                type="button"
              >
                <div className="stat-card-top">
                  <div className="stat-icon total">
                    <Mail size={18} />
                  </div>
                  <span className="stat-label">TOTAL EMAILS</span>
                </div>
                <h2>{gmailEmails.length}</h2>
                <p className="stat-description">Emails in Gmail inbox</p>
              </button>

              <button
                className="stat-card"
                onClick={() => openDashboardView("Safe Emails")}
                type="button"
              >
                <div className="stat-card-top">
                  <div className="stat-icon safe">
                    <ShieldCheck size={18} />
                  </div>
                  <span
                    className="stat-label"
                    style={{
                      fontSize: "15px",
                      fontWeight: 700,
                      letterSpacing: "0.3px",
                    }}
                  >
                    SAFE EMAILS
                  </span>
                </div>
                <h2>{safeCount}</h2>
                <p className="stat-description">Safe messages detected</p>
              </button>

              <button
                className="stat-card"
                onClick={() => openDashboardView("Spam Emails")}
                type="button"
              >
                <div className="stat-card-top">
                  <div className="stat-icon spam">
                    <Ban size={18} />
                  </div>
                  <span
                    className="stat-label"
                    style={{
                      fontSize: "15px",
                      fontWeight: 700,
                      letterSpacing: "0.3px",
                    }}
                  >
                    SPAM EMAILS
                  </span>
                </div>
                <h2>{spamCount}</h2>
                <p className="stat-description">Spam messages detected</p>
              </button>

              <button
                className="stat-card"
                onClick={() => openDashboardView("Phishing Emails")}
                type="button"
              >
                <div className="stat-card-top">
                  <div className="stat-icon phishing">
                    <AlertTriangle size={18} />
                  </div>
                  <span
                    className="stat-label"
                    style={{
                      fontSize: "15px",
                      fontWeight: 700,
                      letterSpacing: "0.3px",
                    }}
                  >
                    PHISHING EMAILS
                  </span>
                </div>
                <h2>{phishingCount ?? (activeOverrideValidationStatus === "failed" ? "—" : "Verifying…")}</h2>
                <p className="stat-description">
                  {phishingCount !== null
                    ? "Phishing messages detected"
                    : activeOverrideValidationStatus === "failed"
                      ? "Saved Inbox overrides could not be verified; warnings remain visible"
                      : "Verifying saved Inbox overrides…"}
                </p>
              </button>
            </section>

            <section className="dashboard-section">
              <div className="section-header">
                <div>
                  <h2>Recent Emails</h2>
                  <p>Latest messages from your Gmail inbox</p>
                </div>
                <button
                  className="view-all-btn"
                  onClick={loadNotifications}
                  type="button"
                >
                  View all <ChevronRight size={14} />
                </button>
              </div>

              <div className="email-list">
                {gmailEmails.slice(0, 7).map((email) => {
                  const classified = classifiedEmails.find(
                    (item) => item.id === email.id
                  );

                  return (
                    <button
                      className="email-item"
                      key={email.id}
                      onClick={() =>
                        openRecentEmail(classified ?? email)
                      }
                      type="button"
                    >
                      <div className="email-avatar">
                        <Mail size={17} />
                      </div>

                      <div className="email-content">
                        <strong>{email.sender}</strong>
                        <span>{email.subject}</span>
                      </div>

                      {classified && (
                        <span className="email-time">
                          {classified.status}
                          {classified.phishingStatus === "Phishing"
                            ? " · Phishing warning"
                            : ""}
                        </span>
                      )}

                      {classified?.phishingStatus === "Review" && (
                        <span
                          style={{
                            color: "#b45309",
                            fontSize: "12px",
                            fontWeight: 700,
                            marginLeft: "8px",
                          }}
                        >
                          Review recommended
                        </span>
                      )}

                      <div className="email-time">{email.time}</div>
                    </button>
                  );
                })}

                {gmailEmails.length === 0 && (
                  <p>
                    No Gmail messages loaded yet. Open Inbox or Notifications
                    to load emails.
                  </p>
                )}
              </div>
            </section>

            <div className="bottom-grid">
              <section className="dashboard-section">
                <div className="section-header">
                  <div>
                    <h2>Threat Overview</h2>
                    
                  </div>
                </div>

                <div className="threat-overview">
                  {[
                    {
                      name: "Safe",
                      status: "Safe",
                      className: "safe-progress",
                      dot: "safe-dot",
                    },
                    {
                      name: "Spam",
                      status: "Spam",
                      className: "spam-progress",
                      dot: "spam-dot",
                    },
                  ].map((item) => {
                    const count = classifiedEmails.filter(
                      (email) => email.status === item.status
                    ).length;

                    const total = classifiedEmails.length;

                    const percentage =
                      total > 0
                        ? Math.round((count / total) * 100)
                        : 0;

                    return (
                      <div className="threat-row" key={item.status}>
                        <div className="threat-info">
                          <span className="threat-name">
                            <span className={"threat-dot " + item.dot}></span>
                            {item.name}
                          </span>
                          <strong>{percentage}%</strong>
                        </div>

                        <div className="progress-track">
                          <div
                            className={
                              "progress-fill " + item.className
                            }
                            style={{ width: percentage + "%" }}
                          ></div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>
            </div>

            <section className="ai-engine-card">
              <div className="ai-engine-icon">
                <ShieldAlert size={25} />
              </div>

              <div className="ai-engine-content">
                <span className="ai-small-title">POWERED BY AI</span>
                <h2>PhishShield AI Engine</h2>
                <p>
                  PhishSense combines machine learning, contextual security
                  rules, text and URL analysis, and risk scoring to detect
                  spam, phishing, and suspicious email activity.
                </p>

                <div className="ai-features">
                  <span>
                    <ScanSearch size={13} />
                    Text &amp; URL Analysis
                  </span>
                  <span>
                    <Brain size={13} />
                    ML Classification
                  </span>
                  <span>
                    <ShieldCheck size={13} />
                    Rule-Based Detection
                  </span>
                  <span>
                    <ChartLine size={13} />
                    Risk Scoring
                  </span>
                </div>
              </div>

              <div className="ai-active">
                <span className="online-dot"></span>
                <strong>ACTIVE</strong>
                <small>Protection running</small>
              </div>
            </section>
          </>
        )}

        {dashboardView !== "Dashboard" && (
          <section className="dashboard-detail-page">
            <div
              className="dashboard-detail-card"
              style={{ width: "100%", maxWidth: "none" }}
            >
              <button
                className="back-dashboard-btn"
                onClick={goDashboard}
                type="button"
              >
                <ChevronRight
                  size={16}
                  style={{ transform: "rotate(180deg)" }}
                />
                Back to Dashboard
              </button>

              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: "12px",
                  flexWrap: "wrap",
                }}
              >
                <h1>{dashboardView}</h1>
              </div>

              {dashboardView === "Total Emails" && (
                <p>{gmailEmails.length} emails received from Gmail.</p>
              )}

              {isLoadingEmails && (
                <p>
                  <Loader2 size={17} />
                  Checking for new emails and classifying only new messages...
                </p>
              )}

              {dashboardView === "Phishing Emails"
                && activeOverrideValidationStatus !== "validated" && (
                <p role="status">
                  {activeOverrideValidationStatus === "pending"
                    ? "Verifying saved Inbox overrides. Phishing warnings remain visible while verification is pending."
                    : "Saved Inbox overrides could not be verified. Phishing warnings remain visible; the count is unavailable."}
                </p>
              )}

              {emailError && (
                <p style={{ color: "#dc2626" }}>{emailError}</p>
              )}

              {!isLoadingEmails &&
                !emailError &&
                hasLoadedEmails && (
                  dashboardView !== "Phishing Emails"
                    || activeOverrideValidationStatus === "validated" ? <p>
                    {filteredEmails.length}{" "}
                    {dashboardView.toLowerCase()} found.
                  </p> : null
                )}

              {!isLoadingEmails &&
                !emailError &&
                hasLoadedEmails &&
                filteredEmails.length === 0 &&
                (dashboardView !== "Phishing Emails" || activeOverrideValidationStatus === "validated") && (
                  <p>No emails were classified into this category.</p>
                )}

              <div className="email-list">
                {filteredEmails.map((email) => (
                <div key={email.id} style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap", borderBottom: dashboardView === "Safe Emails" ? "1px solid #e5e7eb" : "none" }}>
                  <button
                    className="email-item"
                    onClick={() => openRecentEmail(email)}
                    type="button"
                  >
                    <div className="email-avatar">
                      <Mail size={17} />
                    </div>

                    <div className="email-content">
                      <strong>{email.sender}</strong>
                      <span>{email.subject}</span>
                      <small>{email.preview}</small>
                    </div>

                    <div
                      className={
                        "email-status " +
                        (email.phishingStatus === "Phishing" ? "spam-status" : email.status === "Safe" ? "safe-status" : email.status === "Spam" ? "spam-status" : "")
                      }
                    >
                      {email.phishingStatus === "Phishing" ? (
                        <AlertTriangle size={12} />
                      ) : email.status === "Safe" ? (
                        <ShieldCheck size={12} />
                      ) : email.status === "Spam" ? (
                        <Ban size={12} />
                      ) : null}
                      {email.phishingStatus === "Phishing" ? "Phishing" : email.status}
                    </div>

                    {email.phishingStatus === "Review" && (
                      <span
                        style={{
                          color: "#b45309",
                          fontSize: "12px",
                          fontWeight: 700,
                          marginLeft: "8px",
                        }}
                      >
                        Review recommended
                      </span>
                    )}

                    <div className="email-time">{email.time}</div>
                  </button>
                  {dashboardView === "Phishing Emails" && email.classification === "Phishing" && (
                    <>
                      <DashboardPhishingFeedback
                        emailId={email.id}
                        subject={email.subject}
                        userId={currentUser?.id ?? ""}
                        onCorrectionApplied={(emailId, version, responseUserId) => applyValidatedSafeCorrection(emailId, version, responseUserId)}
                        onInboxOverrideApplied={(emailId, responseUserId) => applyValidatedInboxOverride(emailId, responseUserId)}
                      />
                      <PhishingWarningBanner
                        explanation={email.phishingExplanation}
                        recoveryStatus={email.phishingExplanationRecoveryStatus}
                      />
                    </>
                  )}
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}

export default App;
























