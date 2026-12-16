import { API_BASE } from "./api";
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
type PhishingStatus =
  | "Phishing"
  | "Legitimate"
  | "Review"
  | "Unclassified";

type AuthUser = {
  user_id?: number | string;
  id?: number | string;
  name?: string;
  email?: string;
  [key: string]: unknown;
};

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

type GmailSnapshot = {
  userId: string;
  fetchedAt: number;
  emails: SelectedEmail[];
};

const EMAIL_CACHE_VERSION = "6";

// Reuse Gmail headers briefly when navigating between pages.
// Manual refresh bypasses this cache.
const GMAIL_SNAPSHOT_TTL = 60 * 1000;

const BODY_FETCH_BATCH_SIZE = 200;
const CLASSIFICATION_BATCH_SIZE = 10;

const getUserCacheKey = (userId: string) =>
  `smartmail_classified_emails_v${EMAIL_CACHE_VERSION}_user_${userId}`;

const getUserScanKey = (userId: string) =>
  `smartmail_scan_results_user_${userId}`;

function readCachedEmails(userId: string): SelectedEmail[] {
  try {
    const saved = localStorage.getItem(getUserCacheKey(userId));

    if (!saved) return [];

    const parsed = JSON.parse(saved);

    if (!Array.isArray(parsed)) return [];

    return parsed.map((email: any) => ({
      id: String(email.id ?? ""),
      status: email.status ?? "Unclassified",
      phishingStatus:
        email.phishingStatus ?? "Unclassified",
      sender: email.sender ?? "",
      address: email.address ?? "",
      subject: email.subject ?? "",
      preview: email.preview ?? "",
      time: email.time ?? "",
    }));
  } catch {
    return [];
  }
}

// Store only classification information.
// Email headers and bodies are retrieved separately.
function saveCachedEmails(
  userId: string,
  emails: SelectedEmail[]
) {
  try {
    const compactEmails = emails.map((email) => ({
      id: String(email.id),
      status: email.status ?? "Unclassified",
      phishingStatus:
        email.phishingStatus ?? "Unclassified",
    }));

    localStorage.setItem(
      getUserCacheKey(userId),
      JSON.stringify(compactEmails)
    );

    window.dispatchEvent(
      new Event("smartmail-classifications-updated")
    );
  } catch (error) {
    console.error(
      "Could not save compact classification cache:",
      error
    );
  }
}

function App() {
  const [page, setPage] = useState("Login");

  const [currentUser, setCurrentUser] =
    useState<AuthUser | null>(null);

  const activeUserIdRef = useRef<string | null>(null);

  const gmailSnapshotRef = useRef<GmailSnapshot | null>(null);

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

  const [gmailEmails, setGmailEmails] =
    useState<SelectedEmail[]>([]);

  const [classifiedEmails, setClassifiedEmails] =
    useState<SelectedEmail[]>([]);

  const [showAccountMenu, setShowAccountMenu] =
    useState(false);

  const [isLoadingEmails, setIsLoadingEmails] =
    useState(false);

  const [emailError, setEmailError] = useState("");

  const [hasLoadedEmails, setHasLoadedEmails] =
    useState(false);

  const [isLoadingNotifications, setIsLoadingNotifications] =
    useState(false);

  const [notificationError, setNotificationError] =
    useState("");

  const classificationPromiseRef = useRef<{
    userId: string;
    promise: Promise<SelectedEmail[]>;
  } | null>(null);

  const isActiveUser = (userId: string) =>
    activeUserIdRef.current === userId;

  useEffect(() => {
    const theme = isDarkMode ? "dark" : "light";

    document.documentElement.setAttribute(
      "data-theme",
      theme
    );

    try {
      localStorage.setItem("smartmail_theme", theme);
    } catch (error) {
      console.error(
        "Could not save theme preference:",
        error
      );
    }
  }, [isDarkMode]);

  // -------------------------------------------------------
  // GMAIL EMAIL RETRIEVAL
  // -------------------------------------------------------

  const fetchGmailEmails = async (
    userId: string,
    forceRefresh = false
  ): Promise<SelectedEmail[]> => {
    if (!isActiveUser(userId)) {
      throw new Error(
        "Your active account changed. Please sign in again."
      );
    }

    const snapshot = gmailSnapshotRef.current;

    // Reuse recent headers for normal page navigation.
    if (
      !forceRefresh &&
      snapshot &&
      snapshot.userId === userId &&
      Date.now() - snapshot.fetchedAt < GMAIL_SNAPSHOT_TTL
    ) {
      console.log(
        "Using recent Gmail header snapshot:",
        snapshot.emails.length
      );

      setGmailEmails(snapshot.emails);

      return snapshot.emails;
    }

    const response = await fetch(
      `${API_BASE}/api/poc1/emails`,
      {
        credentials: "include",
        cache: "no-store",
      }
    );

    if (!response.ok) {
      throw new Error(
        `Gmail request failed. Server returned ${response.status}.`
      );
    }

    const data = await response.json();

    if (!Array.isArray(data.emails)) {
      throw new Error(
        "Gmail returned an invalid email response."
      );
    }

    const emails: SelectedEmail[] = data.emails.map(
      (email: any, index: number) => ({
        id: String(
          email.id ?? email.email_id ?? index
        ),
        sender:
          email.sender ??
          email.sender_name ??
          "Unknown Sender",
        address: email.address ?? "",
        subject: email.subject ?? "(No subject)",
        preview: email.preview ?? "",
        time: email.time ?? "",
        unread:
          email.unread === true ||
          String(email.read_status ?? "").toLowerCase() ===
            "unread" ||
          String(email.readStatus ?? "").toLowerCase() ===
            "unread",
        status: "Unclassified",
        phishingStatus: "Unclassified",
      })
    );

    if (!isActiveUser(userId)) {
      throw new Error(
        "Your active account changed. Please sign in again."
      );
    }

    gmailSnapshotRef.current = {
      userId,
      fetchedAt: Date.now(),
      emails,
    };

    setGmailEmails(emails);

    console.log("GMAIL EMAILS LOADED:", {
      userId,
      count: emails.length,
      forceRefresh,
    });

    return emails;
  };

  // -------------------------------------------------------
  // EMAIL DETAILS
  // -------------------------------------------------------

  const fetchEmailDetails = async (
    email: SelectedEmail
  ): Promise<SelectedEmail> => {
    const userId = activeUserIdRef.current;

    if (!userId) {
      throw new Error("Please sign in again.");
    }

    const response = await fetch(
      `${API_BASE}/api/poc1/emails/${encodeURIComponent(
        email.id
      )}`,
      {
        credentials: "include",
      }
    );

    if (!response.ok) {
      throw new Error("Could not load email details.");
    }

    const data = await response.json();
    const details = data.email ?? data;

    if (!isActiveUser(userId)) {
      throw new Error(
        "Your active account changed. Please try again."
      );
    }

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

  // -------------------------------------------------------
  // POC2 AND POC3 CLASSIFICATION
  // -------------------------------------------------------

  // POC2 controls Safe / Spam.
  // POC3 independently controls Phishing / Legitimate / Review.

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

    const requestDetection = async (
      endpoint: string
    ) => {
      const response = await fetch(
        `${API_BASE}${endpoint}`,
        {
          method: "POST",
          credentials: "include",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify(payload),
        }
      );

      if (!response.ok) {
        throw new Error(
          `${endpoint} returned HTTP ${response.status}.`
        );
      }

      const result = await response.json();

      if (result?.success === false) {
        throw new Error(
          `${endpoint} returned an unsuccessful result: ${
            result?.message ??
            result?.error ??
            "Unknown error"
          }`
        );
      }

      return result;
    };

    const [poc2Outcome, poc3Outcome] =
      await Promise.allSettled([
        requestDetection("/api/poc2/detect"),
        requestDetection("/api/poc3/detect"),
      ]);

    let status: EmailStatus = "Unclassified";

    // POC2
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

      if (
        ["spam", "junk", "1"].includes(label)
      ) {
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
          "POC2 returned an unrecognized result:",
          result
        );
      }
    } else {
      console.error(
        `POC2 failed for ${email.subject}:`,
        poc2Outcome.reason
      );
    }

    let phishingStatus: PhishingStatus =
      "Unclassified";

    // POC3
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
        rawPrediction === undefined ||
        rawPrediction === null
          ? Number.NaN
          : Number(rawPrediction);

      if (
        ["review", "needs review", "needs_review"].includes(
          label
        )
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
          "POC3 returned an unconfirmed result:",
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

  // -------------------------------------------------------
  // SCAN RESULTS STORAGE
  // -------------------------------------------------------

  const saveScanResults = (
    userId: string,
    results: SelectedEmail[]
  ) => {
    const scanCacheKey = getUserScanKey(userId);

    // Keep the existing threat fields for SpamPhishing.
    // Bodies are deliberately excluded.
    const compactScanResults = results
      .filter(
        (email) =>
          email.status !== "Unclassified" ||
          email.phishingStatus !== "Unclassified"
      )
      .map((email) => ({
        email_id: String(email.id),
        scanned: true,
        status: email.status,
        phishing_status:
          email.phishingStatus ?? "Unclassified",
        is_phishing:
          email.phishingStatus === "Phishing",
        threat: {
          id: String(email.id),
          sender: String(
            email.sender ?? ""
          ).slice(0, 80),
          subject: String(
            email.subject ?? ""
          ).slice(0, 120),
          type: email.status,
          email: String(
            email.address ?? ""
          ).slice(0, 100),
          body: String(
            email.preview ?? ""
          ).slice(0, 80),
          time: String(
            email.time ?? ""
          ).slice(0, 40),
        },
      }));

    try {
      localStorage.setItem(
        scanCacheKey,
        JSON.stringify(compactScanResults)
      );
    } catch (error) {
      console.warn(
        "Scan cache is full. Retrying with smaller data.",
        error
      );

      try {
        // Retry with classification information only.
        const smallerScanResults = compactScanResults.map(
          (email) => ({
            email_id: email.email_id,
            scanned: email.scanned,
            status: email.status,
            phishing_status: email.phishing_status,
            is_phishing: email.is_phishing,
          })
        );

        localStorage.removeItem(scanCacheKey);

        localStorage.setItem(
          scanCacheKey,
          JSON.stringify(smallerScanResults)
        );
      } catch (retryError) {
        console.error(
          "Could not save scan cache. Classifications remain available in the application.",
          retryError
        );
      }
    }
  };

  // -------------------------------------------------------
  // LOAD AND CLASSIFY EMAILS
  // -------------------------------------------------------

  const loadClassifiedEmails = async (
    forceGmailRefresh = false
  ): Promise<void> => {
    const userId = activeUserIdRef.current;

    if (!userId) {
      setEmailError(
        "Please sign in to your PhishSense account."
      );
      return;
    }

    const existingScan = classificationPromiseRef.current;

    if (
      existingScan?.userId === userId
    ) {
      setIsLoadingEmails(true);

      try {
        const results = await existingScan.promise;

        if (isActiveUser(userId)) {
          setClassifiedEmails(results);
          setHasLoadedEmails(true);
        }
      } catch (error) {
        console.error(error);
      } finally {
        if (isActiveUser(userId)) {
          setIsLoadingEmails(false);
        }
      }

      return;
    }

    setIsLoadingEmails(true);
    setEmailError("");

    const scanPromise = (async (): Promise<
      SelectedEmail[]
    > => {
      const freshEmails = await fetchGmailEmails(
        userId,
        forceGmailRefresh
      );

      if (!isActiveUser(userId)) return [];

      const cachedEmails = readCachedEmails(userId);

      const cachedById = new Map(
        cachedEmails.map((email) => [
          email.id,
          email,
        ])
      );

      // Reuse only emails that have both classifications.
      const alreadyClassified: SelectedEmail[] =
        freshEmails
          .filter((email) =>
            cachedById.has(email.id)
          )
          .map((email): SelectedEmail => {
            const cached = cachedById.get(email.id)!;

            return {
              ...email,
              ...cached,
              sender: email.sender,
              address: email.address,
              subject: email.subject,
              preview: email.preview,
              time: email.time,
              unread: email.unread,
              phishingStatus:
                cached.phishingStatus ??
                "Unclassified",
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

      let results: SelectedEmail[] = [
        ...alreadyClassified,
      ];

      // Show Gmail headers immediately.
      // Do not make the user wait for all classifications.
      const updateDisplayedEmails = (
        classified: SelectedEmail[]
      ) => {
        const classifiedById = new Map(
          classified.map((email) => [
            email.id,
            email,
          ])
        );

        if (isActiveUser(userId)) {
          setClassifiedEmails(
            freshEmails.map(
              (email) =>
                classifiedById.get(email.id) ?? email
            )
          );
        }
      };

      if (isActiveUser(userId)) {
        updateDisplayedEmails(results);

        setHasLoadedEmails(true);
        setIsLoadingEmails(false);
      }

      saveCachedEmails(userId, results);

      // ---------------------------------------------------
      // FETCH BODIES ONLY FOR EMAILS NEEDING CLASSIFICATION
      // ---------------------------------------------------

      if (emailsToClassify.length > 0) {
        const bodyMap: Record<string, string> = {};

        try {
          for (
            let index = 0;
            index < emailsToClassify.length;
            index += BODY_FETCH_BATCH_SIZE
          ) {
            if (!isActiveUser(userId)) return [];

            const uidBatch = emailsToClassify.slice(
              index,
              index + BODY_FETCH_BATCH_SIZE
            );

            const bodyResponse = await fetch(
              `${API_BASE}/api/poc1/emails/batch-bodies`,
              {
                method: "POST",
                credentials: "include",
                headers: {
                  "Content-Type": "application/json",
                },
                body: JSON.stringify({
                  uids: uidBatch.map(
                    (email) => email.id
                  ),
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
              throw new Error(
                "Batch body endpoint returned invalid data."
              );
            }

            Object.assign(
              bodyMap,
              bodyData.bodies
            );
          }
        } catch (error) {
          console.error(
            "Batch email body retrieval failed:",
            error
          );
        }

        // -------------------------------------------------
        // CLASSIFY IN SMALL BATCHES
        // -------------------------------------------------

        for (
          let index = 0;
          index < emailsToClassify.length;
          index += CLASSIFICATION_BATCH_SIZE
        ) {
          if (!isActiveUser(userId)) return [];

          const batch = emailsToClassify.slice(
            index,
            index + CLASSIFICATION_BATCH_SIZE
          );

          const batchResults = await Promise.all(
            batch.map((email) =>
              classifyEmail(
                email,
                String(bodyMap[email.id] ?? "")
              )
            )
          );

          if (!isActiveUser(userId)) return [];

          results = [...results, ...batchResults];

          saveCachedEmails(userId, results);

          updateDisplayedEmails(results);
        }
      }

      if (!isActiveUser(userId)) return [];

      // Remove emails that no longer exist in the current inbox.
      const freshIds = new Set(
        freshEmails.map((email) => email.id)
      );

      results = results.filter((email) =>
        freshIds.has(email.id)
      );

      saveCachedEmails(userId, results);
      saveScanResults(userId, results);

      setClassifiedEmails(
        freshEmails.map((email) => {
          const classified = results.find(
            (item) => item.id === email.id
          );

          return classified ?? email;
        })
      );

      setHasLoadedEmails(true);

      console.log("PHISHSENSE CLASSIFICATION COMPLETE:", {
        userId,
        gmailCount: freshEmails.length,
        classifiedCount: results.length,
        remainingUnclassified:
          freshEmails.length - results.length,
      });

      return results;
    })();

    classificationPromiseRef.current = {
      userId,
      promise: scanPromise,
    };

    try {
      const results = await scanPromise;

      if (isActiveUser(userId)) {
        setClassifiedEmails((previous) => {
          const resultById = new Map(
            results.map((email) => [
              email.id,
              email,
            ])
          );

          return previous.map(
            (email) =>
              resultById.get(email.id) ?? email
          );
        });

        setHasLoadedEmails(true);
      }
    } catch (error) {
      console.error(
        "Dashboard email loading failed:",
        error
      );

      if (isActiveUser(userId)) {
        setEmailError(
          error instanceof Error
            ? error.message
            : "Unable to load your emails."
        );
      }
    } finally {
      if (
        classificationPromiseRef.current?.userId ===
        userId
      ) {
        classificationPromiseRef.current = null;
      }

      if (isActiveUser(userId)) {
        setIsLoadingEmails(false);
      }
    }
  };

  // -------------------------------------------------------
  // GMAIL CONNECTION CHECK
  // -------------------------------------------------------

  const checkGmailConnection = async (
    userId: string
  ): Promise<boolean> => {
    if (!isActiveUser(userId)) return false;

    const response = await fetch(
      `${API_BASE}/api/gmail/status`,
      {
        method: "GET",
        credentials: "include",
        headers: {
          Accept: "application/json",
        },
      }
    );

    if (!response.ok) {
      throw new Error(
        `Could not check Gmail connection. Server returned ${response.status}.`
      );
    }

    const data = await response.json();

    const connected =
      data.connected === true ||
      data.gmail_connected === true ||
      data.gmailConnected === true ||
      data.is_connected === true ||
      data.gmail?.connected === true ||
      String(data.status ?? "").toLowerCase() ===
        "connected";

    console.log(
      "PHISHSENSE GMAIL CONNECTION STATUS:",
      {
        userId,
        connected,
        gmailAddress:
          data.email ??
          data.gmail_address ??
          data.gmail?.email,
      }
    );

    return connected;
  };

  // -------------------------------------------------------
  // SIGN OUT
  // -------------------------------------------------------

  const handleSignOut = async () => {
    setShowAccountMenu(false);

    const previousUserId = activeUserIdRef.current;

    activeUserIdRef.current = null;

    classificationPromiseRef.current = null;
    gmailSnapshotRef.current = null;

    setCurrentUser(null);
    setGmailEmails([]);
    setClassifiedEmails([]);
    setSelectedRecentEmail(null);
    setDashboardView("Dashboard");
    setHasLoadedEmails(false);
    setIsLoadingEmails(false);
    setEmailError("");
    setNotificationError("");
    setPage("Login");

    try {
      const response = await fetch(
        `${API_BASE}/api/auth/logout`,
        {
          method: "POST",
          credentials: "include",
          headers: {
            Accept: "application/json",
          },
        }
      );

      if (!response.ok) {
        console.error(
          "Server logout returned:",
          response.status
        );
      }
    } catch (error) {
      console.error(
        "Could not contact logout endpoint:",
        error
      );
    }

    console.info(
      "Signed out account:",
      previousUserId
    );
  };

  // -------------------------------------------------------
  // NOTIFICATIONS
  // -------------------------------------------------------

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

  // Manual refresh bypasses the short-lived Gmail snapshot.
  const handleGlobalRefresh = () => {
    if (page === "Notifications") {
      void loadNotifications();
    } else {
      void loadClassifiedEmails(true);
    }
  };

  // -------------------------------------------------------
  // RESTORE LOGIN SESSION
  // -------------------------------------------------------

  useEffect(() => {
    let mounted = true;

    const activateUser = async (
      suppliedUser: AuthUser | null,
      forceSessionLookup = false
    ) => {
      let user: AuthUser | null = suppliedUser;

      let rawUserId = user?.user_id ?? user?.id;

      if (
        forceSessionLookup ||
        rawUserId === undefined ||
        rawUserId === null
      ) {
        try {
          const response = await fetch(
            `${API_BASE}/api/auth/me`,
            {
              method: "GET",
              credentials: "include",
              headers: {
                Accept: "application/json",
              },
            }
          );

          if (!response.ok) {
            throw new Error(
              `Authentication check failed: HTTP ${response.status}`
            );
          }

          const data = await response.json();

          if (
            data.success !== true ||
            !data.user
          ) {
            throw new Error(
              "No authenticated user was returned."
            );
          }

          user = data.user as AuthUser;

          rawUserId =
            user.user_id ?? user.id;
        } catch (error) {
          console.error(
            "Could not recover authenticated user:",
            error
          );

          if (mounted) {
            setEmailError(
              "Your login session could not be restored. Please sign in again."
            );

            setPage("Login");
          }

          return;
        }
      }

      if (!mounted) return;

      if (
        rawUserId === undefined ||
        rawUserId === null
      ) {
        console.error(
          "Authenticated user has no user ID:",
          user
        );

        setEmailError(
          "Your account ID could not be verified."
        );

        setPage("Login");

        return;
      }

      const userId = String(rawUserId);

      console.log(
        "PHISHSENSE AUTHENTICATED USER:",
        {
          userId,
          email: user?.email,
          name: user?.name,
        }
      );

      activeUserIdRef.current = userId;

      classificationPromiseRef.current = null;
      gmailSnapshotRef.current = null;

      setCurrentUser({
        ...(user ?? {}),
        user_id: rawUserId,
      });

      setGmailEmails([]);
      setClassifiedEmails([]);
      setSelectedRecentEmail(null);
      setDashboardView("Dashboard");
      setShowAccountMenu(false);
      setHasLoadedEmails(false);
      setIsLoadingEmails(false);
      setEmailError("");
      setNotificationError("");

      // Restore only this account's classification cache.
      const cached = readCachedEmails(userId);

      if (cached.length > 0) {
        setClassifiedEmails(cached);
      }

      try {
        const gmailConnected =
          await checkGmailConnection(userId);

        if (
          !mounted ||
          !isActiveUser(userId)
        ) {
          return;
        }

        if (gmailConnected) {
          setPage("Dashboard");
          setEmailError("");

          void loadClassifiedEmails();
        } else {
          setGmailEmails([]);
          setClassifiedEmails([]);
          setHasLoadedEmails(false);
          setPage("Settings");
          setEmailError("");
        }
      } catch (error) {
        console.error(
          "Gmail connection check failed:",
          error
        );

        if (
          mounted &&
          isActiveUser(userId)
        ) {
          setGmailEmails([]);
          setHasLoadedEmails(false);
          setPage("Settings");

          setEmailError(
            error instanceof Error
              ? error.message
              : "Could not verify your Gmail connection."
          );
        }
      }
    };

    const handleLoginSuccess = (event: Event) => {
      const customEvent =
        event as CustomEvent<{
          user?: AuthUser;
        }>;

      void activateUser(
        customEvent.detail?.user ?? null
      );
    };

    window.addEventListener(
      "smartmail-login-success",
      handleLoginSuccess
    );

    const params = new URLSearchParams(
      window.location.search
    );

    const gmailCallback = params.get("gmail");

    if (
      gmailCallback === "connected" ||
      gmailCallback === "error"
    ) {
      window.history.replaceState(
        {},
        document.title,
        window.location.pathname
      );

      if (gmailCallback === "error") {
        console.warn(
          "Google Gmail authorization did not complete successfully."
        );
      }

      void activateUser(null, true);
    }

    return () => {
      mounted = false;

      window.removeEventListener(
        "smartmail-login-success",
        handleLoginSuccess
      );
    };
  }, []);

  // -------------------------------------------------------
  // NAVIGATION
  // -------------------------------------------------------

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
      void loadClassifiedEmails();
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

  const openSettings = () => {
    setPage("Settings");
    setSelectedRecentEmail(null);
    setShowAccountMenu(false);
  };

  const openRecentEmail = (email: SelectedEmail) => {
    setSelectedRecentEmail(email);
    setPage("RecentEmail");
    setShowAccountMenu(false);
  };

  const openSharedInboxEmail = async (
    email: SelectedEmail
  ): Promise<SelectedEmail> => {
    const fullEmail =
      await fetchEmailDetails(email);

    const correctedEmail: SelectedEmail = {
      ...fullEmail,
      status: email.status,
      phishingStatus:
        email.phishingStatus ?? "Unclassified",
    };

    setSelectedRecentEmail(correctedEmail);

    return correctedEmail;
  };

  const openDashboardView = (
    view: DashboardView
  ) => {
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

  // -------------------------------------------------------
  // GLOBAL EVENTS
  // -------------------------------------------------------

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

    window.addEventListener(
      "open-notifications",
      handleOpenNotifications
    );

    window.addEventListener(
      "open-profile",
      handleOpenProfile
    );

    return () => {
      window.removeEventListener(
        "open-notifications",
        handleOpenNotifications
      );

      window.removeEventListener(
        "open-profile",
        handleOpenProfile
      );
    };
  }, []);

  const handleNavKeyDown = (
    event: KeyboardEvent<HTMLDivElement>,
    action: () => void
  ) => {
    if (
      event.key === "Enter" ||
      event.key === " "
    ) {
      event.preventDefault();
      action();
    }
  };

  // -------------------------------------------------------
  // DASHBOARD COUNTS
  // -------------------------------------------------------

  const getFilteredEmails = () => {
    if (dashboardView === "Safe Emails") {
      return classifiedEmails.filter(
        (email) => email.status === "Safe"
      );
    }

    if (dashboardView === "Spam Emails") {
      return classifiedEmails.filter(
        (email) => email.status === "Spam"
      );
    }

    if (dashboardView === "Phishing Emails") {
      return classifiedEmails.filter(
        (email) =>
          email.phishingStatus === "Phishing"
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
    (email) =>
      email.phishingStatus === "Phishing"
  ).length;

  const displayName =
    currentUser?.name ||
    currentUser?.email?.split("@")[0] ||
    "PhishSense User";

  const displayEmail =
    currentUser?.email || "";

  const avatarText = displayName
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) =>
      part.charAt(0).toUpperCase()
    )
    .join("");

  // -------------------------------------------------------
  // SIDEBAR
  // -------------------------------------------------------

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
          className={
            "nav-item " +
            (activePage === "Dashboard" ? "active" : "")
          }
          onClick={goDashboard}
          role="button"
          tabIndex={0}
          onKeyDown={(event) =>
            handleNavKeyDown(event, goDashboard)
          }
        >
          <LayoutDashboard size={18} />
          <span>Dashboard</span>
        </div>

        <div
          className={
            "nav-item " +
            (activePage === "Inbox" ? "active" : "")
          }
          onClick={openInbox}
          role="button"
          tabIndex={0}
          onKeyDown={(event) =>
            handleNavKeyDown(event, openInbox)
          }
        >
          <InboxIcon size={18} />
          <span>Inbox</span>
        </div>

        <div
          className={
            "nav-item " +
            (activePage === "EmailDetection"
              ? "active"
              : "")
          }
          onClick={openEmailDetection}
          role="button"
          tabIndex={0}
          onKeyDown={(event) =>
            handleNavKeyDown(
              event,
              openEmailDetection
            )
          }
        >
          <ShieldCheck size={18} />
          <span>Email Detection</span>
        </div>

        <div
          className={
            "nav-item " +
            (activePage === "Categories" ? "active" : "")
          }
          onClick={openCategories}
          role="button"
          tabIndex={0}
          onKeyDown={(event) =>
            handleNavKeyDown(event, openCategories)
          }
        >
          <FolderOpen size={18} />
          <span>Categories</span>
        </div>

        <div
          className={
            "nav-item " +
            (activePage === "SpamPhishing"
              ? "active"
              : "")
          }
          onClick={openSpamPhishing}
          role="button"
          tabIndex={0}
          onKeyDown={(event) =>
            handleNavKeyDown(
              event,
              openSpamPhishing
            )
          }
        >
          <ShieldAlert size={18} />
          <span>Spam / Phishing</span>
        </div>

        <div
          className={
            "nav-item " +
            (activePage === "Settings" ? "active" : "")
          }
          onClick={openSettings}
          role="button"
          tabIndex={0}
          onKeyDown={(event) =>
            handleNavKeyDown(event, openSettings)
          }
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

        <div className="online-status">
          ● ENGINE ONLINE
        </div>
      </div>
    </aside>
  );

  // -------------------------------------------------------
  // TOP BAR
  // -------------------------------------------------------

  const renderTopBar = (title: string) => (
    <header className="top-bar">
      <div className="page-title">
        <span>{title}</span>
      </div>

      <div className="top-actions">
        <button
          type="button"
          onClick={handleGlobalRefresh}
          disabled={
            isLoadingEmails ||
            isLoadingNotifications
          }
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
              isLoadingEmails ||
              isLoadingNotifications
                ? "not-allowed"
                : "pointer",
            opacity:
              isLoadingEmails ||
              isLoadingNotifications
                ? 0.6
                : 1,
            boxShadow:
              "0 3px 10px rgba(124, 58, 237, 0.3)",
            transition: "all 0.2s ease",
          }}
        >
          <RefreshCw
            size={19}
            strokeWidth={2.5}
          />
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
              {unreadCount > 99
                ? "99+"
                : unreadCount}
            </span>
          )}
        </button>

        <div style={{ position: "relative" }}>
          <button
            className="profile"
            onClick={() =>
              setShowAccountMenu(
                (previous) => !previous
              )
            }
            title="Open account menu"
            type="button"
          >
            <div className="profile-avatar">
              {avatarText || "U"}
            </div>

            <div className="profile-info">
              <strong>{displayName}</strong>
              <span>
                {displayEmail || "Signed in"}
              </span>
            </div>
          </button>

          {showAccountMenu && (
            <div
              style={{
                position: "absolute",
                top: "calc(100% + 8px)",
                right: 0,
                width: "250px",
                background:
                  "var(--card-bg, #ffffff)",
                color:
                  "var(--text-primary, #111827)",
                border:
                  "1px solid var(--border-color, #e5e7eb)",
                borderRadius: "12px",
                boxShadow:
                  "0 10px 25px rgba(0,0,0,0.12)",
                padding: "8px",
                zIndex: 1000,
              }}
            >
              <div style={{ padding: "10px 12px" }}>
                <strong
                  style={{
                    display: "block",
                    fontSize: "14px",
                  }}
                >
                  {displayName}
                </strong>

                <span
                  style={{
                    fontSize: "12px",
                    color:
                      "var(--text-secondary, #6b7280)",
                  }}
                >
                  {displayEmail}
                </span>
              </div>

              <button
                type="button"
                onClick={() =>
                  void handleSignOut()
                }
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
                Sign out / Switch account
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );

  // -------------------------------------------------------
  // LOGIN
  // -------------------------------------------------------

  if (page === "Login") {
    return <LoginApp />;
  }

  if (
    !currentUser ||
    !activeUserIdRef.current
  ) {
    return <LoginApp />;
  }

  // -------------------------------------------------------
  // NOTIFICATIONS PAGE
  // -------------------------------------------------------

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
              style={{
                width: "100%",
                maxWidth: "none",
              }}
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
                  boxShadow:
                    "0 3px 12px rgba(124, 58, 237, 0.4)",
                  transition: "all 0.2s ease",
                }}
              >
                <ArrowLeft
                  size={21}
                  strokeWidth={2.7}
                />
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
                  <h1 style={{ marginBottom: "6px" }}>
                    Recent Emails
                  </h1>

                  <p style={{ margin: 0 }}>
                    Messages from your connected Gmail inbox
                  </p>
                </div>
              </div>

              {isLoadingNotifications && (
                <div
                  style={{
                    padding: "35px",
                    textAlign: "center",
                  }}
                >
                  <Loader2 size={25} />

                  <p>
                    Loading and checking your Gmail emails...
                  </p>
                </div>
              )}

              {notificationError && (
                <p style={{ color: "#dc2626" }}>
                  {notificationError}
                </p>
              )}

              {!isLoadingNotifications &&
                !notificationError &&
                classifiedEmails.map((email) => (
                  <button
                    key={email.id}
                    className="email-item"
                    onClick={() =>
                      openRecentEmail(email)
                    }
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
                      {email.status === "Safe" && (
                        <ShieldCheck size={12} />
                      )}

                      {email.status === "Spam" && (
                        <Ban size={12} />
                      )}

                      {email.status}
                    </div>

                    {email.phishingStatus ===
                      "Phishing" && (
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

                    <div className="email-time">
                      {email.time}
                    </div>

                    {email.unread && (
                      <span className="online-dot"></span>
                    )}
                  </button>
                ))}

              {!isLoadingNotifications &&
                !notificationError &&
                classifiedEmails.length === 0 && (
                  <p>
                    No emails were found in your Gmail inbox.
                  </p>
                )}
            </div>
          </section>
        </main>
      </div>
    );
  }

  // -------------------------------------------------------
  // RECENT EMAIL DETAILS
  // -------------------------------------------------------

  if (
    page === "RecentEmail" &&
    selectedRecentEmail
  ) {
    return (
      <div className="app">
        {renderSidebar("Dashboard")}

        <main className="main-content">
          {renderTopBar("Email Details")}

          <section className="dashboard-detail-page">
            <div className="dashboard-detail-card">
              <button
                className="back-dashboard-btn"
                onClick={() => {
                  if (
                    dashboardView === "Notifications"
                  ) {
                    setPage("Notifications");
                  } else {
                    goDashboard();
                  }
                }}
                type="button"
              >
                <ChevronRight
                  size={16}
                  style={{
                    transform: "rotate(180deg)",
                  }}
                />
                Back
              </button>

              <div className="email-detail-header">
                <div className="detail-avatar">
                  {selectedRecentEmail.sender.charAt(0)}
                </div>

                <div className="detail-sender">
                  <h2>
                    {selectedRecentEmail.sender}
                  </h2>

                  <span>
                    {selectedRecentEmail.address}
                  </span>
                </div>

                <span
                  className={
                    "inbox-status " +
                    selectedRecentEmail.status.toLowerCase()
                  }
                >
                  {selectedRecentEmail.status ===
                    "Safe" && (
                    <ShieldCheck size={13} />
                  )}

                  {selectedRecentEmail.status ===
                    "Spam" && (
                    <Ban size={13} />
                  )}

                  {selectedRecentEmail.status}
                </span>
              </div>

              <div className="email-detail-content">
                <h2>
                  {selectedRecentEmail.subject}
                </h2>

                {selectedRecentEmail.phishingStatus ===
                  "Phishing" && (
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

                {selectedRecentEmail.phishingStatus ===
                  "Review" && (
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

                {selectedRecentEmail.phishingStatus ===
                  "Legitimate" && (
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

                <p className="detail-time">
                  {selectedRecentEmail.time}
                </p>

                <div className="detail-divider"></div>

                <p className="detail-body">
                  {selectedRecentEmail.body ??
                    selectedRecentEmail.preview}
                </p>
              </div>
            </div>
          </section>
        </main>
      </div>
    );
  }

  // -------------------------------------------------------
  // EMAIL DETECTION
  // -------------------------------------------------------

  if (page === "EmailDetection") {
    return (
      <div className="app">
        {renderSidebar("EmailDetection")}

        <main className="main-content">
          {renderTopBar("Email Detection")}

          <EmailDetection
            onOpenLogin={() =>
              void handleSignOut()
            }
          />
        </main>
      </div>
    );
  }

  // -------------------------------------------------------
  // CATEGORIES
  // -------------------------------------------------------

  if (page === "Categories") {
    const categoryUserId =
      currentUser?.user_id ??
      currentUser?.id ??
      null;

    return (
      <div className="app">
        {renderSidebar("Categories")}

        <main className="main-content">
          {renderTopBar("Categories")}

          <Categories
            key={String(
              categoryUserId ?? "no-user"
            )}
            userId={categoryUserId}
          />
        </main>
      </div>
    );
  }

  // -------------------------------------------------------
  // SPAM / PHISHING
  // -------------------------------------------------------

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

  // -------------------------------------------------------
  // SETTINGS
  // -------------------------------------------------------

  if (page === "Settings") {
    return (
      <div className="app">
        {renderSidebar("Settings")}

        <main className="main-content">
          {renderTopBar("PhishSense Settings")}

          <SettingsPage
            onSignOut={() =>
              void handleSignOut()
            }
            isDarkMode={isDarkMode}
            onToggleDarkMode={() =>
              setIsDarkMode(
                (previous) => !previous
              )
            }
          />
        </main>
      </div>
    );
  }

  // -------------------------------------------------------
  // INBOX
  // -------------------------------------------------------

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
            onRefresh={() =>
              loadClassifiedEmails(true)
            }
            onOpenEmail={openSharedInboxEmail}
          />
        </main>
      </div>
    );
  }

  // -------------------------------------------------------
  // DASHBOARD
  // -------------------------------------------------------

  const filteredEmails = getFilteredEmails();

  return (
    <div className="app">
      {renderSidebar("Dashboard")}

      <main className="main-content">
        {renderTopBar(
          dashboardView === "Dashboard"
            ? "Dashboard"
            : dashboardView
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
                onClick={() =>
                  openDashboardView("Total Emails")
                }
                type="button"
              >
                <div className="stat-card-top">
                  <div className="stat-icon total">
                    <Mail size={18} />
                  </div>

                  <span className="stat-label">
                    TOTAL EMAILS
                  </span>
                </div>

                <h2>{gmailEmails.length}</h2>

                <p className="stat-description">
                  Emails in Gmail inbox
                </p>
              </button>

              <button
                className="stat-card"
                onClick={() =>
                  openDashboardView("Safe Emails")
                }
                type="button"
              >
                <div className="stat-card-top">
                  <div className="stat-icon safe">
                    <ShieldCheck size={18} />
                  </div>

                  <span className="stat-label">
                    SAFE EMAILS
                  </span>
                </div>

                <h2>{safeCount}</h2>

                <p className="stat-description">
                  Safe messages detected
                </p>
              </button>

              <button
                className="stat-card"
                onClick={() =>
                  openDashboardView("Spam Emails")
                }
                type="button"
              >
                <div className="stat-card-top">
                  <div className="stat-icon spam">
                    <Ban size={18} />
                  </div>

                  <span className="stat-label">
                    SPAM EMAILS
                  </span>
                </div>

                <h2>{spamCount}</h2>

                <p className="stat-description">
                  Spam messages detected
                </p>
              </button>

              <button
                className="stat-card"
                onClick={() =>
                  openDashboardView("Phishing Emails")
                }
                type="button"
              >
                <div className="stat-card-top">
                  <div className="stat-icon phishing">
                    <AlertTriangle size={18} />
                  </div>

                  <span className="stat-label">
                    PHISHING EMAILS
                  </span>
                </div>

                <h2>{phishingCount}</h2>

                <p className="stat-description">
                  Phishing messages detected
                </p>
              </button>
            </section>

            <section className="dashboard-section">
              <div className="section-header">
                <div>
                  <h2>Recent Emails</h2>

                  <p>
                    Latest messages from your Gmail inbox
                  </p>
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
                  const classified =
                    classifiedEmails.find(
                      (item) =>
                        item.id === email.id
                    );

                  return (
                    <button
                      className="email-item"
                      key={email.id}
                      onClick={() =>
                        openRecentEmail(
                          classified ?? email
                        )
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

                          {classified.phishingStatus ===
                          "Phishing"
                            ? " · Phishing warning"
                            : ""}
                        </span>
                      )}

                      {classified?.phishingStatus ===
                        "Review" && (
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

                      <div className="email-time">
                        {email.time}
                      </div>
                    </button>
                  );
                })}

                {gmailEmails.length === 0 && (
                  <p>
                    No Gmail messages loaded yet. Open Inbox or Notifications to load emails.
                  </p>
                )}
              </div>
            </section>

            <div className="bottom-grid">
              <section className="dashboard-section">
                <div className="section-header">
                  <div>
                    <h2>Threat Overview</h2>

                    <p>
                      Based on POC2 spam/ham classifications
                    </p>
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
                    const count =
                      classifiedEmails.filter(
                        (email) =>
                          email.status === item.status
                      ).length;

                    const total =
                      classifiedEmails.length;

                    const percentage =
                      total > 0
                        ? Math.round(
                            (count / total) * 100
                          )
                        : 0;

                    return (
                      <div
                        className="threat-row"
                        key={item.status}
                      >
                        <div className="threat-info">
                          <span className="threat-name">
                            <span
                              className={
                                "threat-dot " +
                                item.dot
                              }
                            ></span>

                            {item.name}
                          </span>

                          <strong>
                            {percentage}%
                          </strong>
                        </div>

                        <div className="progress-track">
                          <div
                            className={
                              "progress-fill " +
                              item.className
                            }
                            style={{
                              width:
                                percentage + "%",
                            }}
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
                <span className="ai-small-title">
                  POWERED BY AI
                </span>

                <h2>PhishShield AI Engine</h2>

                <p>
                  Gmail messages are analyzed using the existing machine learning spam detection model and independent phishing detection model.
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
              style={{
                width: "100%",
                maxWidth: "none",
              }}
            >
              <button
                className="back-dashboard-btn"
                onClick={goDashboard}
                type="button"
              >
                <ChevronRight
                  size={16}
                  style={{
                    transform: "rotate(180deg)",
                  }}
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
                <p>
                  {gmailEmails.length} emails received from Gmail.
                </p>
              )}

              {isLoadingEmails && (
                <p>
                  <Loader2 size={17} />
                  Checking for new emails and classifying only new messages...
                </p>
              )}

              {emailError && (
                <p style={{ color: "#dc2626" }}>
                  {emailError}
                </p>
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
                  <p>
                    No emails were classified into this category.
                  </p>
                )}

              <div className="email-list">
                {filteredEmails.map((email) => (
                  <button
                    className="email-item"
                    key={email.id}
                    onClick={() =>
                      openRecentEmail(email)
                    }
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
                      {email.status === "Safe" && (
                        <ShieldCheck size={12} />
                      )}

                      {email.status === "Spam" && (
                        <Ban size={12} />
                      )}

                      {email.status}
                    </div>

                    {email.phishingStatus ===
                      "Phishing" && (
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

                    <div className="email-time">
                      {email.time}
                    </div>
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