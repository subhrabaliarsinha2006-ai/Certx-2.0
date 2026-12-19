from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import certx.scanner.tls_scanner as scanner


class FakeSMTPConnection:
    def __init__(self):
        self.responses = [
            b"220 mail.example.com Ready\r\n",
            b"250-mail.example.com\r\n",
            b"250 STARTTLS\r\n",
            b"220 Ready to start TLS\r\n",
        ]
        self.commands = []
        self.closed = False

    def recv(self, size):
        if not self.responses:
            return b""
        chunk = self.responses[0][:size]
        self.responses[0] = self.responses[0][size:]
        if not self.responses[0]:
            self.responses.pop(0)
        return chunk

    def sendall(self, data):
        self.commands.append(data)

    def close(self):
        self.closed = True


class FakeTLSConnection:
    def __init__(self):
        self.closed = False

    def getpeercert(self, binary_form=False):
        assert binary_form is True
        return b"fake-certificate"

    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("FAKE-AES-256-GCM", "TLSv1.3", 256)

    def close(self):
        self.closed = True


class FakeTLSContext:
    def __init__(self, smtp_connection):
        self.smtp_connection = smtp_connection
        self.server_hostname = None
        self.tls_connection = FakeTLSConnection()

    def wrap_socket(self, connection, server_hostname=None):
        assert connection is self.smtp_connection
        if connection.commands:
            assert connection.commands == [
                b"EHLO certx-monitor.invalid\r\n",
                b"STARTTLS\r\n",
            ]
        self.server_hostname = server_hostname
        return self.tls_connection


def make_fake_certificate():
    now = datetime.now(timezone.utc)

    return SimpleNamespace(
        not_valid_before_utc=now - timedelta(days=10),
        not_valid_after_utc=now + timedelta(days=90),
        serial_number=12345,
        subject=SimpleNamespace(
            rfc4514_string=lambda: "CN=mail.example.com"
        ),
        issuer=SimpleNamespace(
            rfc4514_string=lambda: "CN=Test CA"
        ),
        public_key=lambda: SimpleNamespace(key_size=2048),
    )


def test_starttls_upgrades_connection_to_tls(monkeypatch):
    smtp_connection = FakeSMTPConnection()
    tls_context = FakeTLSContext(smtp_connection)

    monkeypatch.setattr(
        scanner,
        "resolve_public_addresses",
        lambda hostname, port: [("fake-address",)],
    )

    monkeypatch.setattr(
        scanner,
        "create_ssl_context",
        lambda ca_bundle_id: tls_context,
    )

    monkeypatch.setattr(
        scanner,
        "connect_to_public_address",
        lambda address, timeout: smtp_connection,
    )

    monkeypatch.setattr(
        scanner.x509,
        "load_der_x509_certificate",
        lambda data: make_fake_certificate(),
    )

    monkeypatch.setattr(
        scanner,
        "extract_subject_alternative_names",
        lambda certificate: {
            "extension_present": True,
            "dns_names": ["mail.example.com"],
            "ip_addresses": [],
        },
    )

    result = scanner.scan_certificate(
        "mail.example.com",
        port=587,
        connection_mode="STARTTLS",
        starttls_protocol="SMTP",
    )

    assert tls_context.server_hostname == "mail.example.com"
    assert result["scan_status"] == "SUCCESS"
    assert result["connection_mode"] == "STARTTLS"
    assert result["tls"]["protocol"] == "TLSv1.3"
    assert result["tls"]["certificate_verified"] is True
    assert tls_context.tls_connection.closed is True


def test_direct_tls_does_not_send_smtp_commands(monkeypatch):
    smtp_connection = FakeSMTPConnection()
    tls_context = FakeTLSContext(smtp_connection)

    monkeypatch.setattr(
        scanner,
        "resolve_public_addresses",
        lambda hostname, port: [("fake-address",)],
    )

    monkeypatch.setattr(
        scanner,
        "create_ssl_context",
        lambda ca_bundle_id: tls_context,
    )

    monkeypatch.setattr(
        scanner,
        "connect_to_public_address",
        lambda address, timeout: smtp_connection,
    )

    monkeypatch.setattr(
        scanner.x509,
        "load_der_x509_certificate",
        lambda data: make_fake_certificate(),
    )

    monkeypatch.setattr(
        scanner,
        "extract_subject_alternative_names",
        lambda certificate: {
            "extension_present": True,
            "dns_names": ["mail.example.com"],
            "ip_addresses": [],
        },
    )

    result = scanner.scan_certificate(
        "mail.example.com",
        port=443,
    )

    assert smtp_connection.commands == []
    assert tls_context.server_hostname == "mail.example.com"
    assert result["connection_mode"] == "TLS"
    assert result["scan_status"] == "SUCCESS"
    assert tls_context.tls_connection.closed is True
