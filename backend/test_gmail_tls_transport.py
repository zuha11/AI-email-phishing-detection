from __future__ import annotations

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
gmail_oauth = importlib.import_module("gmail_oauth")


class GmailTLSServiceTransportTests(unittest.TestCase):
    def test_service_uses_configured_ca_bundle_and_user_credentials(self):
        with tempfile.NamedTemporaryFile() as bundle:
            credentials = object()
            transport = object()
            service = object()
            with patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": bundle.name, "SSL_CERT_FILE": ""}), \
                 patch.object(gmail_oauth, "_load_credentials", return_value=credentials) as load, \
                 patch.object(gmail_oauth.httplib2, "Http", return_value=Mock()) as http_factory, \
                 patch.object(gmail_oauth, "AuthorizedHttp", return_value=transport) as authorized_factory, \
                 patch.object(gmail_oauth, "build", return_value=service) as build:
                result = gmail_oauth.get_gmail_service("account-a")

        self.assertIs(result, service)
        load.assert_called_once_with("account-a")
        http_factory.assert_called_once_with(
            ca_certs=bundle.name,
            timeout=gmail_oauth.GMAIL_HTTP_TIMEOUT_SECONDS,
        )
        authorized_factory.assert_called_once_with(credentials, http=http_factory.return_value)
        build.assert_called_once_with("gmail", "v1", http=transport, cache_discovery=False)

    def test_ssl_cert_file_fallback_is_used_when_requests_bundle_is_absent(self):
        with tempfile.NamedTemporaryFile() as bundle:
            credentials = object()
            with patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": "", "SSL_CERT_FILE": bundle.name}), \
                 patch.object(gmail_oauth.httplib2, "Http", return_value=Mock()) as http_factory, \
                 patch.object(gmail_oauth, "AuthorizedHttp", return_value=object()):
                gmail_oauth._build_gmail_authorized_http(credentials)
        http_factory.assert_called_once_with(
            ca_certs=bundle.name,
            timeout=gmail_oauth.GMAIL_HTTP_TIMEOUT_SECONDS,
        )

    def test_default_ca_verification_remains_enabled_without_custom_bundle(self):
        with patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": "", "SSL_CERT_FILE": ""}), \
             patch.object(gmail_oauth.httplib2, "Http", return_value=Mock()) as http_factory, \
             patch.object(gmail_oauth, "AuthorizedHttp", return_value=object()):
            gmail_oauth._build_gmail_authorized_http(object())
        http_factory.assert_called_once_with(
            ca_certs=None,
            timeout=gmail_oauth.GMAIL_HTTP_TIMEOUT_SECONDS,
        )

    def test_missing_configured_bundle_fails_closed(self):
        credentials = object()
        with patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": str(Path(tempfile.gettempdir()) / "missing-phishsense-ca.pem"), "SSL_CERT_FILE": ""}), \
             patch.object(gmail_oauth.httplib2, "Http") as http_factory:
            with self.assertRaisesRegex(RuntimeError, "Configured HTTPS CA bundle is unavailable"):
                gmail_oauth._build_gmail_authorized_http(credentials)
        http_factory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
