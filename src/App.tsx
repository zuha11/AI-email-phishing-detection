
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

const API_BASE = "https://127.0.0.1:5000";

const EMAIL_CACHE_KEY = "smartmail_classified_emails_v6";
const EMAIL_CACHE_VERSION = "6";

const LEGACY_CACHE_KEYS = [
  "smartmail_classified_emails_v2",
  "smartmail_classified_emails_v3",
  "smartmail_classified_emails_v4",
];

// Five demonstration emails for the Review page.
// These are static examples and are not real Gmail messages.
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

function readCachedEmails(): SelectedEmail[] {
  try {
    const saved = localStorage.getItem(EMAIL_CACHE_KEY);
    if (!saved) return [];

    const parsed = JSON.parse(saved);
    if (!Array.isArray(parsed)) return [];

    return parsed.map((email: any) => ({
      ...email,
      status: email.status ?? "Unclassified",
      phishingStatus: email.phishingStatus ?? "Unclassified",
    }));
  } catch {
    return [];
  }
}

function saveCachedEmails(emails: SelectedEmail[]) {
  try {
    localStorage.setItem(EMAIL_CACHE_KEY, JSON.stringify(emails));
    localStorage.setItem(
      "smartmail_classification_version",
      EMAIL_CACHE_VERSION
    );
    window.dispatchEvent(new Event("smartmail-classifications-updated"));
  } catch (error) {
    console.error("Could not save classification results:", error);
  }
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
    useState<SelectedEmail[]>(() => readCachedEmails());

  const [showAccountMenu, setShowAccountMenu] = useState(false);
  const [isLoadingEmails, setIsLoadingEmails] = useState(false);
  const [emailError, setEmailError] = useState("");

  const [hasLoadedEmails, setHasLoadedEmails] = useState(
    () => readCachedEmails().length > 0
  );

  const [isLoadingNotifications, setIsLoadingNotifications] =
    useState(false);

  const [notificationError, setNotificationError] = useState("");

  const classificationPromiseRef =
    useRef<Promise<SelectedEmail[]> | null>(null);

  useEffect(() => {
    const theme = isDarkMode ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", theme);

    try {
      localStorage.setItem("smartmail_theme", theme);
    } catch (error) {
      console.error("Could not save theme preference:", error);
    }
  }, [isDarkMode]);

  const fetchGmailEmails = async (): Promise<SelectedEmail[]> => {
    const response = await fetch(`${API_BASE}/api/poc1/emails`);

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

    setGmailEmails(emails);
    return emails;
  };

  const fetchEmailDetails = async (
    email: SelectedEmail
  ): Promise<SelectedEmail> => {
    const response = await fetch(
      `${API_BASE}/api/poc1/emails/${encodeURIComponent(email.id)}`
    );

    if (!response.ok) {
      throw new Error("Could not load email details.");
    }

    const data = await response.json();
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

  // POC2 and POC3 are independent.
  // POC2 alone controls Safe/Spam placement.
  // POC3 alone controls phishing warnings.
  const classifyEmail = async (
    email: SelectedEmail,
    bodyText: string
  ): Promise<SelectedEmail> => {
    const fullEmail: SelectedEmail = {
      ...email,
      body: bodyText,
      status: "Unclassified",
      phishingStatus: "Unclassified",
    };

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
      const response = await fetch(`${API_BASE}${endpoint}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      });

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

    // POC2: Spam / Ham. Only this result controls folder placement.
    let status: EmailStatus = "Unclassified";

    if (poc2Outcome.status === "fulfilled") {
      const result = poc2Outcome.value;

      const label = String(
        result?.label ??
          result?.predicted_label ??
          result?.classification ??
          result?.prediction_label ??
          ""
      )
        .trim()
        .toLowerCase();

      const rawClassId =
        result?.class_id ??
        result?.prediction ??
        result?.predicted_class;

      const classId =
        rawClassId === undefined || rawClassId === null
          ? Number.NaN
          : Number(rawClassId);

      if (["spam", "junk", "1"].includes(label)) {
        status = "Spam";
      } else if (
        [
          "ham",
          "legitimate",
          "ham/legitimate",
          "not spam",
          "non-spam",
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
        console.error(
          `POC2 returned an unrecognized classification for ${email.subject}:`,
          result
        );
      }
    } else {
      console.error(
        `POC2 failed for ${email.subject}:`,
        poc2Outcome.reason
      );
    }

    // POC3: Phishing / Legitimate. Never changes POC2 placement.
    let phishingStatus: PhishingStatus = "Unclassified";

    if (poc3Outcome.status === "fulfilled") {
      const result = poc3Outcome.value;

      const label = String(
        result?.label ??
          result?.predicted_label ??
          result?.classification ??
          result?.prediction_label ??
          ""
      )
        .trim()
        .toLowerCase();

      const rawPrediction =
        result?.prediction ??
        result?.class_id ??
        result?.predicted_class;

      const prediction =
        rawPrediction === undefined || rawPrediction === null
          ? Number.NaN
          : Number(rawPrediction);

      if (
        [
          "review",
          "needs review",
          "needs_review",
        ].includes(label)
      ) {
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
          "non-phishing",
          "non phishing",
        ].includes(label)
      ) {
        phishingStatus = "Legitimate";
      } else if (
        !label &&
        (prediction === 1 ||
          String(rawPrediction).toLowerCase() === "true")
      ) {
        phishingStatus = "Phishing";
      } else if (
        !label &&
        (prediction === 0 ||
          String(rawPrediction).toLowerCase() === "false")
      ) {
        phishingStatus = "Legitimate";
      }

      if (phishingStatus === "Unclassified") {
        console.warn(
          `POC3 did not return a confirmed phishing/legitimate result for ${email.subject}:`,
          result
        );
      }
    } else {
      console.error(
        `POC3 failed for ${email.subject}:`,
        poc3Outcome.reason
      );
    }

    return {
      ...fullEmail,
      status,
      phishingStatus,
    };
  };

  const loadClassifiedEmails = async (): Promise<void> => {
    if (classificationPromiseRef.current) {
      setIsLoadingEmails(true);

      try {
        const results = await classificationPromiseRef.current;
        setClassifiedEmails(results);
        setHasLoadedEmails(true);
      } catch (error) {
        console.error(error);
      } finally {
        setIsLoadingEmails(false);
      }

      return;
    }

    setIsLoadingEmails(true);
    setEmailError("");

    const scanPromise = (async (): Promise<SelectedEmail[]> => {
      const freshEmails = await fetchGmailEmails();
      const cachedEmails = readCachedEmails();

      try {
        const legacyCachesFound = LEGACY_CACHE_KEYS.filter((key) =>
          localStorage.getItem(key)
        );

        if (legacyCachesFound.length > 0) {
          console.info(
            "Legacy classification caches were found and left untouched. " +
              "Current results are being generated in the v6 cache:",
            legacyCachesFound
          );
        }
      } catch (error) {
        console.warn("Could not inspect legacy classification caches:", error);
      }

      const cachedById = new Map(
        cachedEmails.map((email) => [email.id, email])
      );

      const alreadyClassified: SelectedEmail[] = freshEmails
        .filter((email) => cachedById.has(email.id))
        .map((email): SelectedEmail => {
          const cached = cachedById.get(email.id)!;

          return {
            ...email,
            ...cached,
            sender: email.sender,
            address: email.address,
            subject: email.subject,
            time: email.time,
            unread: email.unread,
            phishingStatus:
              cached.phishingStatus ?? "Unclassified",
          };
        })
        .filter(
          (email) =>
            email.status !== "Unclassified" &&
            email.phishingStatus !== "Unclassified"
        );

      const classifiedIds = new Set(
        alreadyClassified.map((email) => email.id)
      );

      const emailsToClassify = freshEmails.filter(
        (email) => !classifiedIds.has(email.id)
      );

      let results: SelectedEmail[] = [...alreadyClassified];

      setClassifiedEmails(results);
      saveCachedEmails(results);

      if (emailsToClassify.length > 0) {
        let bodyMap: Record<string, string> = {};

        try {
          const bodyResponse = await fetch(
            `${API_BASE}/api/poc1/emails/batch-bodies`,
            {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                uids: emailsToClassify.map((email) => email.id),
              }),
            }
          );

          if (!bodyResponse.ok) {
            throw new Error(
              `Batch body request failed: HTTP ${bodyResponse.status}.`
            );
          }

          const bodyData = await bodyResponse.json();

          if (
            bodyData?.success !== true ||
            !bodyData.bodies ||
            typeof bodyData.bodies !== "object"
          ) {
            throw new Error("Batch body endpoint returned invalid data.");
          }

          bodyMap = bodyData.bodies as Record<string, string>;

          console.info(
            `Retrieved ${Object.keys(bodyMap).length} of ${emailsToClassify.length} email bodies.`
          );
        } catch (error) {
          console.error("Batch email body retrieval failed:", error);
        }

        const batchSize = 10;

        for (
          let index = 0;
          index < emailsToClassify.length;
          index += batchSize
        ) {
          const batch = emailsToClassify.slice(
            index,
            index + batchSize
          );

          const batchResults: SelectedEmail[] = await Promise.all(
            batch.map((email) =>
              classifyEmail(email, String(bodyMap[email.id] ?? ""))
            )
          );

          results = [...results, ...batchResults];

          saveCachedEmails(results);
          setClassifiedEmails([...results]);
        }
      }

      const freshIds = new Set(freshEmails.map((email) => email.id));
      results = results.filter((email) => freshIds.has(email.id));

      saveCachedEmails(results);
      setClassifiedEmails(results);
      setHasLoadedEmails(true);

      // Save compact scan metadata only.
      // Email bodies are already stored in the classification cache.
      const scanSummary = results.map((email) => ({
        email_id: email.id,
        scanned:
          email.status !== "Unclassified" ||
          email.phishingStatus !== "Unclassified",
        phishing_status:
          email.phishingStatus ?? "Unclassified",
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
          "smartmail_scan_results",
          JSON.stringify(scanSummary)
        );
      } catch (error) {
        console.warn(
          "Could not save compact scan results. Removing the old scan cache and retrying:",
          error
        );

        try {
          localStorage.removeItem("smartmail_scan_results");
          localStorage.setItem(
            "smartmail_scan_results",
            JSON.stringify(scanSummary)
          );
        } catch (retryError) {
          console.warn(
            "Scan results could not be cached. Live classification results are still available:",
            retryError
          );
        }
      }

      return results;
    })();

    classificationPromiseRef.current = scanPromise;

    try {
      const results = await scanPromise;
      setClassifiedEmails(results);
      setHasLoadedEmails(true);
    } catch (error) {
      console.error("Dashboard email loading failed:", error);
      setEmailError(
        error instanceof Error
          ? error.message
          : "Unable to load your emails."
      );
    } finally {
      classificationPromiseRef.current = null;
      setIsLoadingEmails(false);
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
    const handleLoginSuccess = () => {
      setPage("Dashboard");
      setDashboardView("Dashboard");
      setSelectedRecentEmail(null);
      setShowAccountMenu(false);

      loadClassifiedEmails().catch((error) => {
        console.error("Could not load dashboard emails:", error);
      });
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

    if (!hasLoadedEmails) {
      loadClassifiedEmails();
    }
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

    if (!hasLoadedEmails) {
      void loadClassifiedEmails();
    }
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
    const fullEmail = await fetchEmailDetails(email);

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
      loadClassifiedEmails();
    }
  };

  useEffect(() => {
    const handleOpenNotifications = () => {
      loadNotifications();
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

  const safeCount = classifiedEmails.filter(
    (email) => email.status === "Safe"
  ).length;

  const spamCount = classifiedEmails.filter(
    (email) => email.status === "Spam"
  ).length;

  const phishingCount = classifiedEmails.filter(
    (email) => email.phishingStatus === "Phishing"
  ).length;

  const reviewEmails = classifiedEmails.filter(
    (email) => email.phishingStatus === "Review"
  );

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
          className={"nav-item " + (activePage === "EmailDetection" ? "active" : "")}
          onClick={openEmailDetection}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, openEmailDetection)}
        >
          <ShieldCheck size={18} />
          <span>Email Detection</span>
        </div>

        <div
          className={"nav-item " + (activePage === "Categories" ? "active" : "")}
          onClick={openCategories}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, openCategories)}
        >
          <FolderOpen size={18} />
          <span>Categories</span>
        </div>

        <div
          className={"nav-item " + (activePage === "SpamPhishing" ? "active" : "")}
          onClick={openSpamPhishing}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => handleNavKeyDown(event, openSpamPhishing)}
        >
          <ShieldAlert size={18} />
          <span>Spam / Phishing</span>
        </div>

        {/* Review sidebar option */}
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
        <div className="online-status">â— ENGINE ONLINE</div>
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
            <div className="profile-avatar">MA</div>
            <div className="profile-info">
              <strong>Maryam Arif</strong>
              <span>Admin</span>
            </div>
          </button>

          {showAccountMenu && (
            <div
              style={{
                position: "absolute",
                top: "calc(100% + 8px)",
                right: 0,
                width: "230px",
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
                <strong style={{ display: "block", fontSize: "14px" }}>
                  Maryam Arif
                </strong>
                <span
                  style={{
                    fontSize: "12px",
                    color: "var(--text-secondary, #6b7280)",
                  }}
                >
                  Admin
                </span>
              </div>

              <button
                type="button"
                onClick={() => {
                  setShowAccountMenu(false);
                  setSelectedRecentEmail(null);
                  setDashboardView("Dashboard");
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

          <section className="dashboard-detail-page" style={{ padding: "28px" }}>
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
                      <span style={{ color: "#b45309", fontSize: "12px", fontWeight: 700, marginLeft: "8px" }}>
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
        {renderSidebar(previousPage === "Review" ? "Review" : previousPage)}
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

  // Separate Review page: five samples and real Gmail review results.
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

                {!isLoadingEmails && !emailError && reviewEmails.length === 0 && (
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
                      style={{ marginBottom: "8px", color: "#b45309" }}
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
          <EmailDetection onOpenLogin={() => setPage("Login")} />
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
            onSignOut={() => setPage("Login")}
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
                <h1>Welcome back ðŸ‘‹</h1>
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
                  <span className="stat-label">SAFE EMAILS</span>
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
                  <span className="stat-label">SPAM EMAILS</span>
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
                  <span className="stat-label">PHISHING EMAILS</span>
                </div>
                <h2>{phishingCount}</h2>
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
                      onClick={() => openRecentEmail(classified ?? email)}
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
                            ? " Â· Phishing warning"
                            : ""}
                        </span>
                      )}
                      {email.phishingStatus === "Review" && (
                        <span style={{ color: "#b45309", fontSize: "12px", fontWeight: 700, marginLeft: "8px" }}>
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
                      total > 0 ? Math.round((count / total) * 100) : 0;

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
                            className={"progress-fill " + item.className}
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
                      <span style={{ color: "#b45309", fontSize: "12px", fontWeight: 700, marginLeft: "8px" }}>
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
