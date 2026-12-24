import "./App.css";
import { useEffect, useRef, useState } from "react";
import type { KeyboardEvent } from "react";

import {
  LayoutDashboard,
  Inbox as InboxIcon,
  ShieldCheck,
  Languages,
  FolderOpen,
  ShieldAlert,
  Settings,
  Bell,
  Mail,
  Ban,
  AlertTriangle,
  ChevronRight,
  Activity,
  Loader2,
  RefreshCw,
  ArrowLeft,
  ClipboardCheck,
} from "lucide-react";

import Inbox from "./pages/Inbox";
import EmailDetection from "./pages/EmailDetection";
import Categories from "./pages/Categories";
import SpamPhishing from "./pages/SpamPhishing";
import SettingsPage from "./pages/Settings";
import LoginApp from "./pages/loginApp";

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

export type SharedInboxEmail = {
  id: string;
  sender: string;
  address: string;
  subject: string;
  preview: string;
  time: string;
  status: EmailStatus;
  phishingStatus?: PhishingStatus;
  body?: string;
  unread?: boolean;
};

type SelectedEmail = SharedInboxEmail;

type AuthenticatedUser = {
  id: string;
  name: string;
  email: string;
  role: string;
};

const API_BASE = "https://127.0.0.1:5000";
const EMAIL_CACHE_VERSION = "9";

const getEmailCacheKey = (userId: string) =>
  `smartmail_classified_emails_v9_user_${userId}`;

const getScanCacheKey = (userId: string) =>
  `smartmail_scan_results_user_${userId}`;

const getVersionKey = (userId: string) =>
  `smartmail_classification_version_user_${userId}`;

const LEGACY_CACHE_KEYS = [
  "smartmail_classified_emails_v2",
  "smartmail_classified_emails_v3",
  "smartmail_classified_emails_v4",
  "smartmail_classified_emails_v6",
  "smartmail_classified_emails_v7",
  "smartmail_classified_emails_v8",
  "smartmail_scan_results",
];

function readCachedEmails(userId: string): SelectedEmail[] {
  try {
    const saved = localStorage.getItem(getEmailCacheKey(userId));
    if (!saved) return [];

    const parsed = JSON.parse(saved);
    if (!Array.isArray(parsed)) return [];

    return parsed.map((email: any) => ({
      id: String(email.id ?? ""),
      sender: email.sender ?? "Unknown Sender",
      address: email.address ?? "",
      subject: email.subject ?? "(No subject)",
      preview: String(email.preview ?? "").slice(0, 200),
      time: email.time ?? "",
      unread: Boolean(email.unread),
      status: email.status ?? "Unclassified",
      phishingStatus: email.phishingStatus ?? "Unclassified",
    }));
  } catch (error) {
    console.error("Could not read this user's email cache:", error);
    return [];
  }
}

function saveCachedEmails(userId: string, emails: SelectedEmail[]) {
  try {
    const classifiedOnly = emails
      .filter(
        (email) =>
          email.status !== "Unclassified" ||
          email.phishingStatus !== "Unclassified"
      )
      .map((email) => ({
        id: email.id,
        sender: email.sender,
        address: email.address,
        subject: email.subject,
        preview: String(email.preview ?? "").slice(0, 160),
        time: email.time,
        unread: Boolean(email.unread),
        status: email.status,
        phishingStatus: email.phishingStatus ?? "Unclassified",
      }));

    localStorage.setItem(
      getEmailCacheKey(userId),
      JSON.stringify(classifiedOnly)
    );

    localStorage.setItem(getVersionKey(userId), EMAIL_CACHE_VERSION);

    window.dispatchEvent(
      new Event("smartmail-classifications-updated")
    );
  } catch (error) {
    console.error(
      "Could not save this user's classification results:",
      error
    );
  }
}

// Extract actual email text from backend response objects.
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

// Five demonstration emails for the Review page.
const REVIEW_SAMPLE_EMAILS: SelectedEmail[] = [
  {
    id: "review-sample-1",
    sender: "Security Notification",
    address: "security-alert@example.test",
    subject: "Unusual sign-in activity",
    preview: "We noticed a sign-in attempt that may need your attention.",
    time: "Sample email",
    status: "Unclassified",
    phishingStatus: "Review",
    body:
      "This is a demonstration email about unusual sign-in activity. " +
      "It is included to show how an email requiring manual review appears in PhishSense. " +
      "This is not a real security notification.",
  },
  {
    id: "review-sample-2",
    sender: "Billing Department",
    address: "billing@example.test",
    subject: "Invoice payment confirmation",
    preview: "Please review the details of this sample invoice notification.",
    time: "Sample email",
    status: "Unclassified",
    phishingStatus: "Review",
    body:
      "This is a sample invoice notification for demonstration purposes. " +
      "Check the sender and the message details before deciding whether an email is legitimate.",
  },
  {
    id: "review-sample-3",
    sender: "Account Support",
    address: "support@example.test",
    subject: "Account verification required",
    preview: "This sample message asks the recipient to verify account information.",
    time: "Sample email",
    status: "Unclassified",
    phishingStatus: "Review",
    body:
      "This demonstration message represents an account verification email. " +
      "It is provided as an example of a message that may need manual inspection. " +
      "It is not connected to a real account.",
  },
  {
    id: "review-sample-4",
    sender: "Delivery Updates",
    address: "shipping@example.test",
    subject: "Delivery status update",
    preview: "A sample delivery update is waiting for your attention.",
    time: "Sample email",
    status: "Unclassified",
    phishingStatus: "Review",
    body:
      "This is a demonstration delivery update. " +
      "The example can be used to show how PhishSense displays messages that require review.",
  },
  {
    id: "review-sample-5",
    sender: "Document Sharing",
    address: "documents@example.test",
    subject: "Shared document notification",
    preview: "Someone has shared a document with you in this sample message.",
    time: "Sample email",
    status: "Unclassified",
    phishingStatus: "Review",
    body:
      "This is a sample shared-document notification. " +
      "It demonstrates a message that should be checked manually before trusting its contents.",
  },
];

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

  const [showAccountMenu, setShowAccountMenu] = useState(false);
  const [isLoadingEmails, setIsLoadingEmails] = useState(false);
  const [emailError, setEmailError] = useState("");
  const [hasLoadedEmails, setHasLoadedEmails] = useState(false);

  const [isLoadingNotifications, setIsLoadingNotifications] =
    useState(false);
  const [notificationError, setNotificationError] = useState("");

  const activeUserIdRef = useRef<string | null>(null);

  const classificationPromiseRef = useRef<{
    userId: string;
    promise: Promise<SelectedEmail[]>;
  } | null>(null);

  const getAuthenticatedUser =
    async (): Promise<AuthenticatedUser> => {
      const response = await fetch(`${API_BASE}/api/auth/me`, {
        method: "GET",
        credentials: "include",
        headers: { Accept: "application/json" },
      });

      if (!response.ok) {
        throw new Error(
          `Could not identify the logged-in user. Server returned ${response.status}.`
        );
      }

      const data = await response.json();
      const user = data?.user ?? data?.data?.user ?? data?.data ?? data;

      const rawId =
        user?.user_id ?? user?.id ?? data?.user_id ?? data?.id;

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
        user?.first_name ?? user?.firstName ?? ""
      ).trim();

      const lastName = String(
        user?.last_name ?? user?.lastName ?? ""
      ).trim();

      const fullName =
        user?.full_name ??
        user?.fullName ??
        user?.name ??
        user?.username ??
        [firstName, lastName].filter(Boolean).join(" ");

      const email = String(
        user?.email ?? user?.email_address ?? data?.email ?? ""
      ).trim();

      return {
        id: String(rawId),
        name: String(fullName ?? "").trim() || email || "User",
        email,
        role: String(user?.role ?? "User"),
      };
    };

  const activateUser = (user: AuthenticatedUser) => {
    const previousUserId = activeUserIdRef.current;
    const accountChanged = previousUserId !== user.id;

    activeUserIdRef.current = user.id;
    setCurrentUser(user);

    if (!accountChanged) return;

    setGmailEmails([]);
    setSelectedRecentEmail(null);
    setClassifiedEmails([]);
    setHasLoadedEmails(false);
    setEmailError("");
    setNotificationError("");
    setShowAccountMenu(false);

    classificationPromiseRef.current = null;

    const userCache = readCachedEmails(user.id);
    setClassifiedEmails(userCache);
    setHasLoadedEmails(userCache.length > 0);

    console.info(
      `Activated account ${user.id}. Loaded ${userCache.length} cached classifications.`
    );
  };

  const clearActiveUser = () => {
    activeUserIdRef.current = null;
    classificationPromiseRef.current = null;

    setCurrentUser(null);
    setGmailEmails([]);
    setClassifiedEmails([]);
    setSelectedRecentEmail(null);
    setHasLoadedEmails(false);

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
    const response = await fetch(`${API_BASE}/api/poc1/emails`, {
      method: "GET",
      credentials: "include",
    });

    if (!response.ok) {
      throw new Error(
        `Gmail request failed. Server returned ${response.status}.`
      );
    }

    const data = await response.json();

    if (!Array.isArray(data.emails)) {
      throw new Error("Gmail returned an invalid email response.");
    }

    const emails: SelectedEmail[] = data.emails.map(
      (email: any, index: number) => ({
        id: String(email.id ?? email.email_id ?? index),
        sender: email.sender ?? email.sender_name ?? "Unknown Sender",
        address: email.address ?? "",
        subject: email.subject ?? "(No subject)",
        preview: email.preview ?? "",
        time: email.time ?? "",
        unread:
          email.unread === true ||
          String(email.read_status ?? "").toLowerCase() === "unread" ||
          String(email.readStatus ?? "").toLowerCase() === "unread",
        status: "Unclassified",
        phishingStatus: "Unclassified",
      })
    );

    if (activeUserIdRef.current === userId) {
      setGmailEmails(emails);
    }

    return emails;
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
      body:
        details.bodyText ??
        details.body ??
        details.text ??
        details.bodyHtml ??
        email.preview,
    };
  };

  // POC2 and POC3 remain independent.
  // Their endpoints and decision mappings are preserved.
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

    if (!bodyText.trim() && !fullEmail.subject.trim()) {
      return fullEmail;
    }

    const payload = {
      subject: fullEmail.subject,
      sender: fullEmail.address || fullEmail.sender,
      receiver: "",
      body: bodyText,
    };

    const requestDetection = async (endpoint: string) => {
      if (activeUserIdRef.current !== userId) {
        throw new Error("Account changed during classification.");
      }

      const response = await fetch(`${API_BASE}${endpoint}`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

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

    const [poc2Outcome, poc3Outcome] = await Promise.allSettled([
      requestDetection("/api/poc2/detect"),
      requestDetection("/api/poc3/detect"),
    ]);

    if (activeUserIdRef.current !== userId) return fullEmail;

    // POC2: Spam / Ham.
    let status: EmailStatus =
      fullEmail.status ?? "Unclassified";

    if (poc2Outcome.status === "fulfilled") {
      const result = poc2Outcome.value;

      const prediction = String(result?.prediction ?? "")
        .trim()
        .toLowerCase()
        .replace(/[_-]+/g, " ");

      const label = String(
        result?.label ??
          result?.predicted_label ??
          result?.classification ??
          result?.prediction_label ??
          ""
      )
        .trim()
        .toLowerCase()
        .replace(/[_-]+/g, " ");

      const rawClassId = result?.class_id ?? result?.predicted_class;

      const classId =
        rawClassId === undefined || rawClassId === null
          ? Number.NaN
          : Number(rawClassId);

      if (["review", "needs review"].includes(prediction)) {
        status = "Unclassified";
      } else if (["spam", "junk"].includes(prediction)) {
        status = "Spam";
      } else if (
        ["non spam", "ham", "legitimate", "ham/legitimate"].includes(
          prediction
        )
      ) {
        status = "Safe";
      } else if (["needs review", "review"].includes(label)) {
        status = "Unclassified";
      } else if (["spam", "junk", "1"].includes(label)) {
        status = "Spam";
      } else if (
        [
          "ham",
          "legitimate",
          "ham/legitimate",
          "not spam",
          "non spam",
        ].includes(label)
      ) {
        status = "Safe";
      } else if (classId === 1) {
        status = "Spam";
      } else if (classId === 0) {
        status = "Safe";
      }

      if (status === "Unclassified") {
        console.log(
          `POC2 requires review or returned an unknown result for ${email.subject}:`,
          result
        );
      }
    } else {
      console.error(
        `POC2 failed for ${email.subject}:`,
        poc2Outcome.reason
      );
    }

    // POC3: Phishing / Legitimate / Review.
    let phishingStatus: PhishingStatus =
      fullEmail.phishingStatus ?? "Unclassified";

    if (poc3Outcome.status === "fulfilled") {
      const result = poc3Outcome.value;
      const poc3Security = result?.poc3_security ?? {};

      const rawPoc3Decision =
        poc3Security?.final_decision ??
        poc3Security?.model_final_decision ??
        poc3Security?.model_prediction ??
        result?.final_decision ??
        result?.model_final_decision ??
        result?.label ??
        result?.predicted_label ??
        result?.prediction_label ??
        result?.prediction;

      const label = String(rawPoc3Decision ?? "")
        .trim()
        .toLowerCase()
        .replace(/[_-]+/g, " ");

      if (["review", "needs review"].includes(label)) {
        phishingStatus = "Review";
      } else if (
        ["phishing", "phish", "malicious"].includes(label)
      ) {
        phishingStatus = "Phishing";
      } else if (
        [
          "legitimate",
          "legit",
          "safe",
          "ham",
          "non phishing",
          "not phishing",
        ].includes(label)
      ) {
        phishingStatus = "Legitimate";
      }

      if (phishingStatus === "Unclassified") {
        console.warn(
          `POC3 did not return a recognized POC3-specific decision for ${email.subject}:`,
          result
        );
      }
    } else {
      console.error(
        `POC3 failed for ${email.subject}:`,
        poc3Outcome.reason
      );
    }

    if (activeUserIdRef.current !== userId) return fullEmail;

    return {
      ...fullEmail,
      status,
      phishingStatus,
    };
  };

  const loadClassifiedEmails = async (): Promise<void> => {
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
    const existingPromise = classificationPromiseRef.current;

    if (
      existingPromise &&
      existingPromise.userId === requestedUserId
    ) {
      setIsLoadingEmails(true);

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

    setIsLoadingEmails(true);
    setEmailError("");

    const scanPromise = (async (): Promise<SelectedEmail[]> => {
      const freshEmails = await fetchGmailEmails(requestedUserId);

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

      // Keep every Gmail message visible and overlay saved classifications.
      const results: SelectedEmail[] = freshEmails.map((email) => {
        const cached = cachedById.get(email.id);

        if (!cached) return email;

        return {
          ...email,
          status: cached.status ?? "Unclassified",
          phishingStatus: cached.phishingStatus ?? "Unclassified",
        };
      });

      if (activeUserIdRef.current !== requestedUserId) return [];

      setClassifiedEmails(results);
      setHasLoadedEmails(true);

      const emailsToClassify = results.filter(
        (email) =>
          email.status === "Unclassified" ||
          email.phishingStatus === "Unclassified"
      );

      const BODY_BATCH_SIZE = 50;
      const bodyMap: Record<string, unknown> = {};

      let bodyFetchStopped = false;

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
          const bodyResponse = await fetch(
            `${API_BASE}/api/poc1/emails/batch-bodies`,
            {
              method: "POST",
              credentials: "include",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                uids: bodyBatch.map((email) => email.id),
              }),
            }
          );

          if (activeUserIdRef.current !== requestedUserId) return [];

          if (!bodyResponse.ok) {
            const errorText = await bodyResponse.text().catch(() => "");
            throw new Error(
              `Batch body request failed: HTTP ${bodyResponse.status}. ${errorText}`
            );
          }

          const bodyData = await bodyResponse.json();

          if (activeUserIdRef.current !== requestedUserId) return [];

          if (
            bodyData?.success !== true ||
            !bodyData.bodies ||
            typeof bodyData.bodies !== "object"
          ) {
            throw new Error("Batch body endpoint returned invalid data.");
          }

          Object.assign(bodyMap, bodyData.bodies);

          console.info(
            `Retrieved ${Object.keys(bodyMap).length} email bodies so far for user ${requestedUserId}.`
          );
        } catch (error) {
          console.error(
            `Could not retrieve Gmail body batch starting at ${index}:`,
            error
          );

          // Stop after the first failed request.
          // Do not repeatedly call Gmail during a quota cooldown.
          bodyFetchStopped = true;
          break;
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
          emailsWithBodies.push({ email, body });
        } else {
          missingBodyCount += 1;
        }
      }

      console.info(
        `Body retrieval summary for user ${requestedUserId}: ` +
          `${emailsWithBodies.length} usable bodies, ` +
          `${missingBodyCount} missing bodies` +
          (bodyFetchStopped
            ? " (retrieval stopped after a failed batch)."
            : ".")
      );

      const CLASSIFICATION_BATCH_SIZE = 10;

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

        if (activeUserIdRef.current !== requestedUserId) return [];

        const updatedById = new Map(
          batchResults.map((email) => [email.id, email])
        );

        for (let i = 0; i < results.length; i += 1) {
          const updated = updatedById.get(results[i].id);

          if (updated) {
            results[i] = updated;
          }
        }

        saveCachedEmails(requestedUserId, results);
        setClassifiedEmails([...results]);
      }

      if (activeUserIdRef.current !== requestedUserId) return [];

      // All Gmail messages remain in memory.
      // Only classified records are written to localStorage.
      saveCachedEmails(requestedUserId, results);
      setClassifiedEmails(results);
      setHasLoadedEmails(true);

      const scanSummary = results
        .filter(
          (email) =>
            email.status !== "Unclassified" ||
            email.phishingStatus !== "Unclassified"
        )
        .map((email) => ({
          email_id: email.id,
          scanned: true,
          phishing_status: email.phishingStatus ?? "Unclassified",
          is_phishing: email.phishingStatus === "Phishing",
          threat:
            email.status === "Unclassified"
              ? null
              : {
                  id: email.id,
                  sender: email.sender,
                  subject: email.subject,
                  type: email.status,
                  email: email.address,
                  time: email.time,
                },
        }));

      try {
        localStorage.setItem(
          getScanCacheKey(requestedUserId),
          JSON.stringify(scanSummary)
        );
      } catch (error) {
        console.warn(
          "Could not save compact scan results:",
          error
        );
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
      void loadClassifiedEmails();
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

  const openEmailDetection = () => {
    setPage("EmailDetection");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);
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

  const openRecentEmail = (email: SelectedEmail) => {
    setPreviousPage(page);
    setSelectedRecentEmail(email);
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
      phishingStatus: email.phishingStatus ?? "Unclassified",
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
    if (dashboardView === "Safe Emails") {
      return classifiedEmails.filter((email) => email.status === "Safe");
    }

    if (dashboardView === "Spam Emails") {
      return classifiedEmails.filter((email) => email.status === "Spam");
    }

    if (dashboardView === "Phishing Emails") {
      return classifiedEmails.filter(
        (email) => email.phishingStatus === "Phishing"
      );
    }

    return classifiedEmails;
  };

 const unreadCount = classifiedEmails.filter(
  (email) => email.unread
).length;

const reviewEmails: SelectedEmail[] = classifiedEmails.filter(
  (email) => email.phishingStatus === "Review"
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
          className={"nav-item " + (activePage === "Settings" ? "active" : "")}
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
        <div className="online-status">● ENGINE ONLINE</div>
      </div>
    </aside>
  );

  const renderTopBar = (title: string) => (
    <header className="top-bar">
      <div className="page-title">
        <span>{title}</span>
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

          <section
            className="dashboard-detail-page"
            style={{ padding: "28px" }}
          >
            <div
              className="dashboard-detail-card"
              style={{ width: "100%", maxWidth: "none" }}
            >
              <button
                type="button"
                onClick={goDashboard}
                title="Back to Dashboard"
                aria-label="Back to Dashboard"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  width: "42px",
                  height: "42px",
                  padding: 0,
                  marginBottom: "18px",
                  border: "2px solid #8b5cf6",
                  borderRadius: "11px",
                  backgroundColor: "#7c3aed",
                  color: "#ffffff",
                  cursor: "pointer",
                  boxShadow: "0 3px 12px rgba(124, 58, 237, 0.4)",
                  transition: "all 0.2s ease",
                }}
              >
                <ArrowLeft size={21} strokeWidth={2.7} />
              </button>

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
                  <h1 style={{ marginBottom: "6px" }}>Recent Emails</h1>
                  <p style={{ margin: 0 }}>
                    Messages from your connected Gmail inbox
                  </p>
                </div>
              </div>

              {isLoadingNotifications && (
                <div style={{ padding: "35px", textAlign: "center" }}>
                  <Loader2 size={25} />
                  <p>Loading and checking your Gmail emails...</p>
                </div>
              )}

              {notificationError && (
                <p style={{ color: "#dc2626" }}>{notificationError}</p>
              )}

              {!isLoadingNotifications &&
                !notificationError &&
                classifiedEmails.map((email) => (
                  <button
                    key={email.id}
                    className="email-item"
                    onClick={() => openRecentEmail(email)}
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

                    <div
                      className={
                        "email-status " +
                        (email.status === "Safe"
                          ? "safe-status"
                          : email.status === "Spam"
                            ? "spam-status"
                            : "")
                      }
                    >
                      {email.status === "Safe" && <ShieldCheck size={12} />}
                      {email.status === "Spam" && <Ban size={12} />}
                      {email.status}
                    </div>

                    {email.phishingStatus === "Phishing" && (
                      <span
                        style={{
                          color: "#dc2626",
                          fontSize: "12px",
                          fontWeight: 700,
                          marginLeft: "8px",
                        }}
                      >
                        <AlertTriangle
                          size={13}
                          style={{
                            display: "inline",
                            verticalAlign: "middle",
                            marginRight: "4px",
                          }}
                        />
                        Phishing warning
                      </span>
                    )}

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
                    {email.unread && <span className="online-dot"></span>}
                  </button>
                ))}

              {!isLoadingNotifications &&
                !notificationError &&
                classifiedEmails.length === 0 && (
                  <p>No emails were found in your Gmail inbox.</p>
                )}
            </div>
          </section>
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

                <span
                  className={
                    "inbox-status " +
                    selectedRecentEmail.status.toLowerCase()
                  }
                >
                  {selectedRecentEmail.status === "Safe" && (
                    <ShieldCheck size={13} />
                  )}
                  {selectedRecentEmail.status === "Spam" && (
                    <Ban size={13} />
                  )}
                  {selectedRecentEmail.status}
                </span>
              </div>

              <div className="email-detail-content">
                <h2>{selectedRecentEmail.subject}</h2>

                {selectedRecentEmail.phishingStatus === "Phishing" && (
                  <div
                    role="alert"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "10px",
                      padding: "13px 16px",
                      margin: "14px 0",
                      border: "1px solid #fecaca",
                      borderRadius: "10px",
                      background: "#fef2f2",
                      color: "#b91c1c",
                      fontSize: "14px",
                      fontWeight: 600,
                    }}
                  >
                    <AlertTriangle size={19} />
                    POC3 Security Warning: Potential phishing email detected.
                  </div>
                )}

                {selectedRecentEmail.phishingStatus === "Review" && (
                  <div
                    role="status"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "10px",
                      padding: "13px 16px",
                      margin: "14px 0",
                      border: "1px solid #fcd34d",
                      borderRadius: "10px",
                      background: "#fffbeb",
                      color: "#92400e",
                      fontSize: "14px",
                      fontWeight: 600,
                    }}
                  >
                    <AlertTriangle size={19} />
                    POC3: Manual review recommended. Verify the sender and email details.
                  </div>
                )}

                {selectedRecentEmail.phishingStatus === "Legitimate" && (
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "8px",
                      margin: "12px 0",
                      color: "#15803d",
                      fontSize: "13px",
                      fontWeight: 600,
                    }}
                  >
                    <ShieldCheck size={16} />
                    POC3: No phishing warning detected.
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
                  <p style={{ margin: 0 }}>
                    Emails that POC3 has marked for manual verification.
                  </p>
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
                  padding: "13px 16px",
                  marginBottom: "24px",
                  border: "1px solid #fcd34d",
                  borderRadius: "10px",
                  background: "rgba(245, 158, 11, 0.08)",
                  color: "var(--text-primary, #78350f)",
                  fontSize: "13px",
                  lineHeight: 1.6,
                }}
              >
                <strong>What does Review mean?</strong>
                <p style={{ margin: "5px 0 0" }}>
                  These messages need an additional manual check. Review does
                  not automatically mean that an email is phishing or legitimate.
                </p>
              </div>

              <div style={{ marginBottom: "28px" }}>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: "12px",
                    flexWrap: "wrap",
                    marginBottom: "14px",
                  }}
                >
                  <div>
                    <h2 style={{ margin: 0, fontSize: "19px" }}>
                      Sample Review Emails
                    </h2>
                    <p style={{ margin: "5px 0 0", fontSize: "13px" }}>
                      Five demonstration messages to show how the Review page works.
                    </p>
                  </div>

                  <span
                    style={{
                      padding: "5px 10px",
                      borderRadius: "20px",
                      background: "rgba(124, 58, 237, 0.12)",
                      color: "#7c3aed",
                      fontSize: "12px",
                      fontWeight: 700,
                    }}
                  >
                    5 SAMPLES
                  </span>
                </div>

                <div className="email-list">
                  {REVIEW_SAMPLE_EMAILS.map((email) => (
                    <button
                      className="email-item"
                      key={email.id}
                      onClick={() => openRecentEmail(email)}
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
                        <small
                          style={{
                            color: "var(--text-secondary, #6b7280)",
                            marginTop: "4px",
                          }}
                        >
                          {email.address}
                        </small>
                      </div>

                      <span
                        style={{
                          padding: "5px 9px",
                          borderRadius: "7px",
                          background: "rgba(124, 58, 237, 0.12)",
                          color: "#7c3aed",
                          fontSize: "11px",
                          fontWeight: 800,
                          whiteSpace: "nowrap",
                        }}
                      >
                        SAMPLE
                      </span>

                      <span
                        style={{
                          padding: "5px 9px",
                          borderRadius: "7px",
                          background: "rgba(245, 158, 11, 0.14)",
                          color: "#b45309",
                          fontSize: "12px",
                          fontWeight: 700,
                          whiteSpace: "nowrap",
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
                    Actual Gmail messages classified as Review by POC3.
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
                      onClick={() => openRecentEmail(email)}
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
          <EmailDetection onOpenLogin={signOutToLogin} />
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
          <Categories />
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
          <SpamPhishing />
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
          <SettingsPage
            onSignOut={signOutToLogin}
            isDarkMode={isDarkMode}
            onToggleDarkMode={() =>
              setIsDarkMode((previous) => !previous)
            }
          />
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
          <Inbox
            emails={classifiedEmails}
            loading={isLoadingEmails}
            error={emailError}
            onRefresh={loadClassifiedEmails}
            onOpenEmail={openSharedInboxEmail}
          />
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
                <h1>Welcome back 👋</h1>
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
        style={{ fontSize: "15px", fontWeight: 700, letterSpacing: "0.3px" }}
      >
        SAFE EMAILS
      </span>
    </div>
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
        style={{ fontSize: "15px", fontWeight: 700, letterSpacing: "0.3px" }}
      >
        SPAM EMAILS
      </span>
    </div>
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
        style={{ fontSize: "15px", fontWeight: 700, letterSpacing: "0.3px" }}
      >
        PHISHING EMAILS
      </span>
    </div>
    <p className="stat-description">Phishing messages detected</p>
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
                    <p>Based on POC2 spam/ham classifications</p>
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
                  Gmail messages are analyzed using the existing machine
                  learning spam detection model and independent phishing
                  detection model.
                </p>

                <div className="ai-features">
                  <span>
                    <Languages size={13} />
                    Language Detection
                  </span>
                  <span>
                    <Activity size={13} />
                    NLP Analysis
                  </span>
                  <span>
                    <ShieldCheck size={13} />
                    ML Classification
                  </span>
                  <span>
                    <AlertTriangle size={13} />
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

              {emailError && (
                <p style={{ color: "#dc2626" }}>{emailError}</p>
              )}

              {!isLoadingEmails &&
                !emailError &&
                hasLoadedEmails && (
                  <p>
                    {filteredEmails.length}{" "}
                    {dashboardView.toLowerCase()} found.
                  </p>
                )}

              {!isLoadingEmails &&
                !emailError &&
                hasLoadedEmails &&
                filteredEmails.length === 0 && (
                  <p>No emails were classified into this category.</p>
                )}

              <div className="email-list">
                {filteredEmails.map((email) => (
                  <button
                    className="email-item"
                    key={email.id}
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
                        (email.status === "Safe"
                          ? "safe-status"
                          : email.status === "Spam"
                            ? "spam-status"
                            : "")
                      }
                    >
                      {email.status === "Safe" && <ShieldCheck size={12} />}
                      {email.status === "Spam" && <Ban size={12} />}
                      {email.status}
                    </div>

                    {email.phishingStatus === "Phishing" && (
                      <span
                        style={{
                          color: "#dc2626",
                          fontSize: "12px",
                          fontWeight: 700,
                        }}
                      >
                        <AlertTriangle
                          size={13}
                          style={{
                            display: "inline",
                            verticalAlign: "middle",
                            marginRight: "4px",
                          }}
                        />
                        Phishing warning
                      </span>
                    )}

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
