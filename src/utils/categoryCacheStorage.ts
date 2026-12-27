export type CategoryEmailCacheRecord = {
  id: string;
  sender: string;
  address: string;
  subject: string;
  preview: string;
  time: string;
  category: string;
  categories: string[];
};

export type CategoryCacheRecord = {
  emails: CategoryEmailCacheRecord[];
  updatedAt: number;
  snapshotKey?: string;
  deferredCount: number;
  schemaVersion: 2;
};

type StorageReaderWriter = Pick<Storage, "getItem" | "setItem">;

export const getCategoryCacheKey = (userId: string | number) =>
  `phishsense:categories:${userId}`;

function readString(record: Record<string, unknown>, key: string): string {
  return typeof record[key] === "string" ? record[key] as string : "";
}

export function compactCategoryEmail(value: unknown): CategoryEmailCacheRecord | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const record = value as Record<string, unknown>;
  return {
    id: readString(record, "id"),
    sender: readString(record, "sender"),
    address: readString(record, "address"),
    subject: readString(record, "subject"),
    preview: readString(record, "preview").slice(0, 160),
    time: readString(record, "time"),
    category: readString(record, "category"),
    categories: Array.isArray(record.categories)
      ? record.categories.filter((item): item is string => typeof item === "string")
      : [],
  };
}

export function compactCategoryEmailList(values: unknown[]): CategoryEmailCacheRecord[] {
  return values
    .map(compactCategoryEmail)
    .filter((email): email is CategoryEmailCacheRecord => email !== undefined);
}

export function compactCategoryCache(value: unknown): CategoryCacheRecord | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const record = value as Record<string, unknown>;
  if (!Array.isArray(record.emails) || typeof record.updatedAt !== "number" || record.schemaVersion !== 2) {
    return undefined;
  }

  const deferredCount = Number(record.deferredCount);
  const cache: CategoryCacheRecord = {
    emails: compactCategoryEmailList(record.emails),
    updatedAt: record.updatedAt,
    deferredCount: Number.isFinite(deferredCount) ? Math.max(0, Math.floor(deferredCount)) : 0,
    schemaVersion: 2,
  };
  if (typeof record.snapshotKey === "string") cache.snapshotKey = record.snapshotKey;
  return cache;
}

/**
 * Read and compact only the authenticated account's Categories cache.
 * The snapshot key and results remain unchanged, so this migration does not
 * invalidate cached categorization or request new categorization work.
 */
export function readAndCompactCategoryCache(
  storage: StorageReaderWriter,
  cacheKey: string,
): CategoryCacheRecord | undefined {
  if (!cacheKey) return undefined;

  let saved: string | null;
  try {
    saved = storage.getItem(cacheKey);
  } catch {
    return undefined;
  }
  if (!saved) return undefined;

  try {
    const compacted = compactCategoryCache(JSON.parse(saved));
    if (!compacted) return undefined;
    const serialized = JSON.stringify(compacted);
    if (serialized !== saved) {
      try {
        storage.setItem(cacheKey, serialized);
      } catch {
        // Keep the compact data available in memory even if quota still blocks
        // the opportunistic persistent rewrite.
      }
    }
    return compacted;
  } catch {
    return undefined;
  }
}
