
import email
import imaplib
import os
import re

from email.header import decode_header
from email.utils import parseaddr


# ---------------------------------------------------------
# GMAIL CONFIGURATION
# ---------------------------------------------------------

IMAP_SERVER = "imap.gmail.com"
IMAP_TIMEOUT = 60

# None = fetch every Inbox email.
MAX_INBOX_EMAILS = None

# POC1 header-fetch performance settings
HEADER_BATCH_SIZE = 50
HEADER_MAX_RETRIES = 2

# POC4 performance settings
POC4_BODY_BATCH_SIZE = 10
POC4_BODY_MAX_BYTES = 65536
POC4_BODY_MAX_RETRIES = 2


# ---------------------------------------------------------
# CONNECT TO GMAIL
# ---------------------------------------------------------

def connect_gmail():
    """Connect to Gmail using configured environment credentials."""

    account = os.environ.get("SMARTMAIL_EMAIL")
    password = os.environ.get("SMARTMAIL_APP_PASSWORD")

    if not account or not password:
        raise RuntimeError(
            "Set SMARTMAIL_EMAIL and SMARTMAIL_APP_PASSWORD "
            "as environment variables before connecting Gmail."
        )

    connection = imaplib.IMAP4_SSL(
        IMAP_SERVER,
        timeout=IMAP_TIMEOUT,
    )

    try:
        connection.login(account, password)
        return connection

    except Exception:
        try:
            connection.logout()
        except Exception:
            pass
        raise


def connect_gmail_inbox():
    """Connect to Gmail and open Inbox in read-only mode."""

    connection = connect_gmail()

    try:
        status, _ = connection.select("INBOX", readonly=True)

        if status != "OK":
            raise RuntimeError("Could not open Gmail Inbox.")

        return connection

    except Exception:
        try:
            connection.logout()
        except Exception:
            pass
        raise


# ---------------------------------------------------------
# EMAIL HEADER HELPERS
# ---------------------------------------------------------

def decode_mime_header(value):
    """Decode an email header into readable text."""

    if not value:
        return ""

    result = []

    for part, encoding in decode_header(value):

        if isinstance(part, bytes):
            try:
                decoded = part.decode(
                    encoding or "utf-8",
                    errors="replace",
                )
            except (LookupError, UnicodeError):
                decoded = part.decode(
                    "utf-8",
                    errors="replace",
                )

            result.append(decoded)

        else:
            result.append(part)

    return "".join(result)


# ---------------------------------------------------------
# EMAIL BODY HELPERS
# ---------------------------------------------------------

def _decode_payload(part):
    """Decode a message part safely into text."""

    payload = part.get_payload(decode=True)

    if not payload:
        return ""

    charset = part.get_content_charset() or "utf-8"

    try:
        return payload.decode(charset, errors="replace")

    except (LookupError, UnicodeError):
        return payload.decode("utf-8", errors="replace")


def extract_email_bodies(message):
    """Extract readable plain-text and HTML email bodies."""

    body_text = []
    body_html = []

    if message.is_multipart():

        for part in message.walk():

            if part.is_multipart():
                continue

            disposition = str(
                part.get("Content-Disposition", "")
            ).lower()

            if "attachment" in disposition:
                continue

            content_type = part.get_content_type()

            if content_type == "text/plain":
                text = _decode_payload(part)

                if text:
                    body_text.append(text)

            elif content_type == "text/html":
                html = _decode_payload(part)

                if html:
                    body_html.append(html)

    else:

        disposition = str(
            message.get("Content-Disposition", "")
        ).lower()

        if "attachment" not in disposition:

            content = _decode_payload(message)

            if message.get_content_type() == "text/html":
                body_html.append(content)
            else:
                body_text.append(content)

    return "\n".join(body_text), "\n".join(body_html)


def get_email_preview(message):
    """Return a short email preview."""

    body_text, body_html = extract_email_bodies(message)
    body = body_text or body_html

    if body.strip():
        return body.strip()[:300]

    return "(No text preview available)"


# ---------------------------------------------------------
# IMAP RESPONSE HELPERS
# ---------------------------------------------------------

def _extract_flags(message_data):
    """Extract IMAP flags from a UID FETCH response."""

    for item in message_data or []:

        if not isinstance(item, tuple):
            continue

        metadata = item[0]

        if not isinstance(metadata, bytes):
            continue

        match = re.search(
            rb"\bFLAGS\s+\(([^)]*)\)",
            metadata,
            flags=re.IGNORECASE,
        )

        if match:
            return {
                flag.decode(
                    "ascii",
                    errors="ignore",
                ).lower()
                for flag in match.group(1).split()
            }

    return set()


def _extract_uid(metadata):
    """Extract UID from IMAP FETCH response metadata."""

    if not isinstance(metadata, bytes):
        return None

    match = re.search(
        rb"\bUID\s+(\d+)\b",
        metadata,
        flags=re.IGNORECASE,
    )

    if not match:
        return None

    return match.group(1).decode("ascii", errors="ignore")


def _parse_header_batch(message_data):
    """
    Parse a batched UID FETCH response.

    Returns:
        Dictionary mapping UID strings to parsed email details.
    """

    results = {}

    for item in message_data or []:

        if not isinstance(item, tuple) or len(item) < 2:
            continue

        metadata = item[0]
        raw_headers = item[1]

        if not isinstance(metadata, bytes):
            continue

        if not isinstance(raw_headers, bytes):
            continue

        uid = _extract_uid(metadata)

        if not uid:
            continue

        try:
            message = email.message_from_bytes(raw_headers)

            sender_name, sender_address = parseaddr(
                decode_mime_header(message.get("From", ""))
            )

            flags = _extract_flags([item])
            unread = "\\seen" not in flags

            results[uid] = {
                "id": uid,

                "sender": (
                    sender_name
                    or sender_address
                    or "Unknown sender"
                ),

                "address": sender_address,

                "subject": decode_mime_header(
                    message.get("Subject", "(No subject)")
                ),

                "preview": (
                    "Open email to view its message preview."
                ),

                "time": decode_mime_header(
                    message.get("Date", "")
                ),

                "unread": unread,

                "readStatus": (
                    "Unread" if unread else "Read"
                ),
            }

        except Exception as exc:
            print(
                f"POC1 DEBUG: Could not parse UID {uid}: {exc}",
                flush=True,
            )

    return results


def _fetch_header_batch(connection, uid_batch):
    """Fetch headers and flags for multiple UIDs in one IMAP request."""

    uid_set = ",".join(uid_batch)

    return connection.uid(
        "fetch",
        uid_set,
        "(UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])",
    )


# ---------------------------------------------------------
# POC1 - FETCH READ AND UNREAD EMAILS
# ---------------------------------------------------------

def fetch_read_unread_emails():
    """
    Fetch lightweight headers for Inbox emails using batched IMAP requests.

    Features:
    - No 251-email limit.
    - Newest emails first.
    - Batched header requests.
    - Read/unread status detection.
    - Read-only Inbox access.
    - BODY.PEEK does not mark messages as read.
    - Reconnection and retry for failed batches.
    """

    connection = None

    try:

        print(
            "POC1 DEBUG: Connecting to Gmail...",
            flush=True,
        )

        connection = connect_gmail_inbox()

        status, data = connection.uid(
            "search",
            None,
            "ALL",
        )

        if status != "OK":
            raise RuntimeError(
                "Could not retrieve Gmail messages."
            )

        if not data or not data[0]:
            print("POC1 DEBUG: Inbox is empty.", flush=True)
            return []

        # Gmail returns UIDs in ascending order.
        # Reverse them so newest emails are processed first.
        message_uids = list(reversed(data[0].split()))

        if MAX_INBOX_EMAILS is not None:
            message_uids = message_uids[:MAX_INBOX_EMAILS]

        message_uids = [
            uid.decode("ascii", errors="ignore")
            for uid in message_uids
        ]

        total = len(message_uids)

        print(
            f"POC1 DEBUG: Inbox emails found: {total}",
            flush=True,
        )

        print(
            f"POC1 DEBUG: Header batch size: {HEADER_BATCH_SIZE}",
            flush=True,
        )

        if total == 0:
            return []

        batches = [
            message_uids[start:start + HEADER_BATCH_SIZE]
            for start in range(0, total, HEADER_BATCH_SIZE)
        ]

        email_results = {}

        print(
            f"POC1 DEBUG: Total header batches: {len(batches)}",
            flush=True,
        )

        for batch_number, uid_batch in enumerate(
            batches,
            start=1,
        ):

            missing_uids = list(uid_batch)
            batch_success = False

            for attempt in range(HEADER_MAX_RETRIES + 1):

                try:

                    if connection is None:
                        connection = connect_gmail_inbox()

                        print(
                            "POC1 DEBUG: Gmail connection restored.",
                            flush=True,
                        )

                    status, message_data = _fetch_header_batch(
                        connection,
                        missing_uids,
                    )

                    if status != "OK":
                        raise RuntimeError(
                            f"Header fetch failed for batch {batch_number}."
                        )

                    parsed_results = _parse_header_batch(
                        message_data
                    )

                    email_results.update(parsed_results)

                    missing_uids = [
                        uid for uid in missing_uids
                        if uid not in email_results
                    ]

                    batch_success = True

                    print(
                        f"POC1 DEBUG: Batch "
                        f"{batch_number}/{len(batches)} "
                        f"| Retrieved {len(parsed_results)} "
                        f"| Missing {len(missing_uids)}",
                        flush=True,
                    )

                    break

                except (
                    imaplib.IMAP4.abort,
                    imaplib.IMAP4.error,
                    TimeoutError,
                    OSError,
                    RuntimeError,
                ) as exc:

                    print(
                        f"POC1 DEBUG: Batch {batch_number} "
                        f"attempt {attempt + 1} failed: {exc}",
                        flush=True,
                    )

                    if connection is not None:
                        try:
                            connection.logout()
                        except Exception:
                            pass

                        connection = None

                    if attempt < HEADER_MAX_RETRIES:
                        try:
                            connection = connect_gmail_inbox()
                        except Exception as reconnect_error:
                            print(
                                "POC1 DEBUG: Reconnection failed: "
                                f"{reconnect_error}",
                                flush=True,
                            )
                            connection = None

            # Fallback: fetch any missing UID individually.
            # This prevents one unusual response from losing an email.
            if missing_uids:

                print(
                    f"POC1 DEBUG: Individual fallback for "
                    f"{len(missing_uids)} messages in batch "
                    f"{batch_number}.",
                    flush=True,
                )

                for uid in missing_uids:

                    for attempt in range(HEADER_MAX_RETRIES + 1):

                        try:

                            if connection is None:
                                connection = connect_gmail_inbox()

                            status, message_data = connection.uid(
                                "fetch",
                                uid.encode("ascii"),
                                "(UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])",
                            )

                            if status != "OK":
                                raise RuntimeError(
                                    f"Could not fetch UID {uid}."
                                )

                            parsed = _parse_header_batch(
                                message_data
                            )

                            email_results.update(parsed)
                            break

                        except Exception as exc:

                            print(
                                f"POC1 DEBUG: Fallback attempt "
                                f"{attempt + 1} failed for UID "
                                f"{uid}: {exc}",
                                flush=True,
                            )

                            if connection is not None:
                                try:
                                    connection.logout()
                                except Exception:
                                    pass

                                connection = None

                            if attempt < HEADER_MAX_RETRIES:
                                try:
                                    connection = connect_gmail_inbox()
                                except Exception:
                                    connection = None

            print(
                f"POC1 DEBUG: Completed batch "
                f"{batch_number}/{len(batches)} "
                f"| Total headers collected: "
                f"{len(email_results)}/{total}",
                flush=True,
            )

        # Preserve newest-first order from the original UID search.
        emails = [
            email_results[uid]
            for uid in message_uids
            if uid in email_results
        ]

        print(
            f"POC1 DEBUG: Returned {len(emails)} email headers "
            f"out of {total} Inbox UIDs.",
            flush=True,
        )

        return emails

    finally:

        if connection is not None:
            try:
                connection.logout()
            except Exception:
                pass


# ---------------------------------------------------------
# POC4 - FETCH EMAIL BODY BATCHES
# ---------------------------------------------------------

def _parse_fetched_body(message_data, body_results):
    """Parse partial email responses and save their text bodies."""

    for item in message_data or []:

        if not isinstance(item, tuple) or len(item) < 2:
            continue

        metadata = item[0]
        raw_message = item[1]

        if not isinstance(raw_message, bytes):
            continue

        uid = _extract_uid(metadata)

        if not uid:
            continue

        try:

            message = email.message_from_bytes(raw_message)

            body_text, body_html = extract_email_bodies(message)

            body_results[uid] = (
                body_text or body_html or ""
            )

        except Exception as exc:

            print(
                f"POC4 BODY DEBUG: Could not parse UID "
                f"{uid}: {exc}",
                flush=True,
            )


def _fetch_body_batch(connection, uid_batch):
    """Fetch a limited amount of raw data for a batch of emails."""

    uid_set = ",".join(uid_batch)

    fetch_command = (
        f"(UID BODY.PEEK[]<0.{POC4_BODY_MAX_BYTES}>)"
    )

    return connection.uid(
        "fetch",
        uid_set,
        fetch_command,
    )


def fetch_email_bodies_by_uid(message_uids):
    """
    Retrieve email bodies using limited-size IMAP fetches.

    Features:
    - Read-only Inbox access.
    - BODY.PEEK preserves unread status.
    - Limited raw-message download per email.
    - Smaller batches.
    - Automatic reconnect and retry.
    - Missing UIDs are retried only.
    """

    if not message_uids:
        return {}

    selected_uids = list(dict.fromkeys(
        str(uid).strip()
        for uid in message_uids
        if str(uid).strip().isdigit()
    ))

    if not selected_uids:
        return {}

    body_results = {}
    connection = None
    total = len(selected_uids)

    try:

        print(
            "POC4 BODY DEBUG: Starting optimized body retrieval.",
            flush=True,
        )

        print(
            f"POC4 BODY DEBUG: Emails to retrieve: {total}",
            flush=True,
        )

        print(
            f"POC4 BODY DEBUG: Batch size: {POC4_BODY_BATCH_SIZE}",
            flush=True,
        )

        print(
            f"POC4 BODY DEBUG: Maximum raw data per email: "
            f"{POC4_BODY_MAX_BYTES} bytes",
            flush=True,
        )

        connection = connect_gmail_inbox()

        batches = [
            selected_uids[start:start + POC4_BODY_BATCH_SIZE]
            for start in range(0, total, POC4_BODY_BATCH_SIZE)
        ]

        for batch_number, uid_batch in enumerate(
            batches,
            start=1,
        ):

            missing_uids = [
                uid for uid in uid_batch
                if uid not in body_results
            ]

            for attempt in range(POC4_BODY_MAX_RETRIES + 1):

                if not missing_uids:
                    break

                try:

                    if connection is None:
                        connection = connect_gmail_inbox()

                        print(
                            "POC4 BODY DEBUG: Gmail reconnected.",
                            flush=True,
                        )

                    status, message_data = _fetch_body_batch(
                        connection,
                        missing_uids,
                    )

                    if status != "OK":
                        raise RuntimeError(
                            f"IMAP fetch failed for batch {batch_number}."
                        )

                    _parse_fetched_body(
                        message_data,
                        body_results,
                    )

                    missing_uids = [
                        uid for uid in missing_uids
                        if uid not in body_results
                    ]

                    if missing_uids:
                        print(
                            f"POC4 BODY DEBUG: "
                            f"{len(missing_uids)} messages missing "
                            f"in batch {batch_number}.",
                            flush=True,
                        )

                    break

                except (
                    imaplib.IMAP4.abort,
                    TimeoutError,
                    OSError,
                    imaplib.IMAP4.error,
                    RuntimeError,
                ) as exc:

                    print(
                        f"POC4 BODY DEBUG: Batch {batch_number} "
                        f"attempt {attempt + 1} failed: {exc}",
                        flush=True,
                    )

                    if connection is not None:
                        try:
                            connection.logout()
                        except Exception:
                            pass

                        connection = None

                    if attempt < POC4_BODY_MAX_RETRIES:
                        try:
                            connection = connect_gmail_inbox()
                        except Exception as reconnect_error:
                            print(
                                "POC4 BODY DEBUG: Reconnection failed: "
                                f"{reconnect_error}",
                                flush=True,
                            )
                            connection = None

            print(
                f"POC4 BODY DEBUG: "
                f"Batch {batch_number}/{len(batches)} complete. "
                f"{len(body_results)}/{total} bodies retrieved.",
                flush=True,
            )

        # Final retry for any missing UIDs.
        missing_uids = [
            uid for uid in selected_uids
            if uid not in body_results
        ]

        if missing_uids:

            print(
                f"POC4 BODY DEBUG: Final retry for "
                f"{len(missing_uids)} missing messages.",
                flush=True,
            )

            for uid in missing_uids:

                for attempt in range(2):

                    try:

                        if connection is None:
                            connection = connect_gmail_inbox()

                        status, message_data = _fetch_body_batch(
                            connection,
                            [uid],
                        )

                        if status == "OK":
                            _parse_fetched_body(
                                message_data,
                                body_results,
                            )

                        break

                    except Exception as exc:

                        print(
                            f"POC4 BODY DEBUG: Retry failed "
                            f"for UID {uid}: {exc}",
                            flush=True,
                        )

                        if connection is not None:
                            try:
                                connection.logout()
                            except Exception:
                                pass

                            connection = None

        print(
            f"POC4 BODY DEBUG: Finished. "
            f"{len(body_results)}/{total} bodies retrieved.",
            flush=True,
        )

        return body_results

    finally:

        if connection is not None:
            try:
                connection.logout()
            except Exception:
                pass


# ---------------------------------------------------------
# POC1 - FETCH ONE EMAIL'S FULL CONTENT
# ---------------------------------------------------------

def fetch_email_content(message_uid):
    """Fetch one email's full content without marking it as read."""

    if (
        not message_uid
        or not str(message_uid).isdigit()
    ):
        raise ValueError("Invalid email ID.")

    connection = None

    try:

        connection = connect_gmail_inbox()

        status, message_data = connection.uid(
            "fetch",
            str(message_uid).encode("ascii"),
            "(BODY.PEEK[])",
        )

        if status != "OK":
            raise RuntimeError(
                "Could not retrieve this email."
            )

        raw_message = next(
            (
                item[1]
                for item in message_data or []
                if isinstance(item, tuple)
                and isinstance(item[1], bytes)
            ),
            None,
        )

        if not raw_message:
            raise RuntimeError(
                "Email content was not found."
            )

        message = email.message_from_bytes(raw_message)

        sender_name, sender_address = parseaddr(
            decode_mime_header(message.get("From", ""))
        )

        body_text, body_html = extract_email_bodies(message)

        return {
            "id": str(message_uid),

            "sender": (
                sender_name
                or sender_address
                or "Unknown sender"
            ),

            "address": sender_address,

            "subject": decode_mime_header(
                message.get("Subject", "(No subject)")
            ),

            "time": decode_mime_header(
                message.get("Date", "")
            ),

            "preview": (
                body_text[:300]
                or body_html[:300]
                or "(No text preview available)"
            ),

            "bodyText": body_text,

            "bodyHtml": body_html,
        }

    finally:

        if connection is not None:
            try:
                connection.logout()
            except Exception:
                pass
