export const POC4_SECURITY_CLASSIFICATION_VERSION = "13";

export type POC4SourceEmail = {
  id: string;
  classification?: string;
  classificationVersion?: string;
  subject?: string;
  preview?: string;
  body?: string;
  sender?: string;
  address?: string;
  display_name?: string;
  time?: string;
  status?: string;
  unread?: boolean;
  manualSafeOverride?: boolean;
};

export type POC4SafeEmailInput = {
  id: string;
  final_classification: "Safe";
  classification_version: string;
  subject: string;
  preview: string;
  body: string;
  sender: string;
  sender_name: string;
  address: string;
  time: string;
  read_status: string;
  unread: boolean;
  manualSafeOverride?: boolean;
};

export type POC4SafeSnapshot = {
  emails: POC4SafeEmailInput[];
  snapshotKey: string;
  deferredCount: number;
};

function hashSnapshot(value: string): string {
  // This is a local cache-change key, not a security signature. The backend
  // independently validates every classification and computes its own hash.
  let hash = 2166136261;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

export function buildPOC4SafeSnapshot(
  sourceEmails: readonly POC4SourceEmail[]
): POC4SafeSnapshot {
  const emails: POC4SafeEmailInput[] = [];
  const seen = new Set<string>();
  let deferredCount = 0;

  for (const source of sourceEmails) {
    if (
      source.classification !== "Safe" ||
      source.classificationVersion !== POC4_SECURITY_CLASSIFICATION_VERSION ||
      source.manualSafeOverride === true
    ) {
      deferredCount += 1;
      continue;
    }

    const id = String(source.id ?? "").trim();
    if (!id || seen.has(id)) {
      deferredCount += 1;
      continue;
    }
    seen.add(id);

    const readStatus = source.unread ? "Unread" : "Read";
    emails.push({
      id,
      final_classification: "Safe",
      classification_version: POC4_SECURITY_CLASSIFICATION_VERSION,
      subject: String(source.subject ?? ""),
      preview: String(source.preview ?? ""),
      body: String(source.body ?? ""),
      sender: String(source.sender ?? source.address ?? source.display_name ?? ""),
      sender_name: String(source.display_name ?? ""),
      address: String(source.address ?? ""),
      time: String(source.time ?? ""),
      read_status: readStatus,
      unread: Boolean(source.unread),
    });
  }

  const snapshotKey = hashSnapshot(JSON.stringify([
    POC4_SECURITY_CLASSIFICATION_VERSION,
    emails.map((email) => [email.id, email.subject, email.body, email.preview, email.sender, email.address, email.time, email.read_status, email.unread]).sort((left, right) => String(left[0]).localeCompare(String(right[0]))),
  ]));

  return { emails, snapshotKey, deferredCount };
}
