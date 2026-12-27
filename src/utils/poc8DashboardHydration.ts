export type InboxOverrideValidationStatus = "pending" | "validated" | "failed";

export type InboxFolderCorrection = {
  folder_override?: string;
};

export type InboxOverrideEmail = {
  id: string;
  classification?: string;
  userInboxOverride?: boolean;
  cachedUserInboxOverrideHint?: boolean;
};

export function preserveCachedInboxOverrideAsUntrustedHint(
  email: Pick<InboxOverrideEmail, "userInboxOverride">,
): Pick<InboxOverrideEmail, "userInboxOverride" | "cachedUserInboxOverrideHint"> {
  return {
    userInboxOverride: false,
    cachedUserInboxOverrideHint: email.userInboxOverride === true,
  };
}

export function applyValidatedInboxOverrides<T extends InboxOverrideEmail>(
  emails: readonly T[],
  corrections: ReadonlyMap<string, InboxFolderCorrection>,
): T[] {
  const validatedIds = new Set(
    Array.from(corrections.entries())
      .filter(([, correction]) => correction.folder_override === "INBOX")
      .map(([emailId]) => emailId),
  );

  return emails.map((email) => ({
    ...email,
    userInboxOverride: validatedIds.has(email.id),
    cachedUserInboxOverrideHint: false,
  }));
}

export function isActivePhishingEmail(email: InboxOverrideEmail): boolean {
  return email.classification?.toLowerCase() === "phishing"
    && email.userInboxOverride !== true;
}

export function getFinalPhishingCount<T extends InboxOverrideEmail>(
  emails: readonly T[],
  validationStatus: InboxOverrideValidationStatus,
): number | null {
  if (validationStatus !== "validated") return null;
  return emails.filter(isActivePhishingEmail).length;
}
