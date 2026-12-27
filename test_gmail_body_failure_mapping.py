import unittest
from googleapiclient.errors import HttpError

from gmail_oauth import _classify_gmail_body_failure


class FakeResponse(dict):
    def __init__(self, status, **headers):
        super().__init__(headers)
        self.status = status
        self.reason = "controlled fixture"


class GmailBodyFailureMappingTests(unittest.TestCase):
    def failure(self, status, content=b"", **headers):
        return HttpError(FakeResponse(status, **headers), content, uri="https://placeholder.invalid")

    def test_quota_honors_retry_after_and_existing_cooldown_class(self):
        result = _classify_gmail_body_failure(
            self.failure(429, b"rate limit", **{"retry-after": "420"})
        )
        self.assertEqual(result, ("gmail_quota", 420, False, True))

    def test_transient_server_retry_after_is_not_misclassified_as_quota(self):
        result = _classify_gmail_body_failure(
            self.failure(503, b"temporarily unavailable", **{"retry-after": "45"})
        )
        self.assertEqual(result, ("gmail_transient_failure", 45, False, False))

    def test_quota_403_is_distinct_from_permission_403(self):
        quota = _classify_gmail_body_failure(
            self.failure(403, b"userRateLimitExceeded", **{"retry-after": "310"})
        )
        permission = _classify_gmail_body_failure(
            self.failure(403, b"insufficientPermission")
        )
        self.assertEqual(quota, ("gmail_quota", 310, False, True))
        self.assertEqual(permission[0], "gmail_authorization_required")
        self.assertTrue(permission[2])

    def test_permanent_authorization_failure_is_not_automatically_retried(self):
        result = _classify_gmail_body_failure(
            self.failure(401, b"authorization invalid")
        )
        self.assertEqual(result[0], "gmail_authorization_required")
        self.assertTrue(result[2])
        self.assertFalse(result[3])


if __name__ == "__main__":
    unittest.main()
