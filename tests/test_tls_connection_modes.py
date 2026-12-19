import pytest

from certx.scanner.tls_scanner import scan_certificate
from certx.scanner.ca_registry import get_ca_bundle_path


def test_tls_mode_rejects_smtp_protocol():
    with pytest.raises(ValueError):
        scan_certificate(
            "www.python.org",
            connection_mode="TLS",
            starttls_protocol="SMTP",
        )


def test_starttls_mode_requires_smtp():
    with pytest.raises(ValueError):
        scan_certificate(
            "www.python.org",
            connection_mode="STARTTLS",
            starttls_protocol="NONE",
        )


def test_starttls_rejects_unsupported_protocol():
    with pytest.raises(ValueError):
        scan_certificate(
            "www.python.org",
            connection_mode="STARTTLS",
            starttls_protocol="IMAP",
        )


def test_rejects_unsupported_connection_mode():
    with pytest.raises(ValueError):
        scan_certificate(
            "www.python.org",
            connection_mode="FTP",
        )


def test_rejects_invalid_port():
    with pytest.raises(ValueError):
        scan_certificate("www.python.org", port=70000)


def test_default_ca_bundle_uses_certifi():
    import certifi

    assert get_ca_bundle_path() == certifi.where()


def test_custom_ca_bundle_path(monkeypatch, tmp_path):
    ca_file = tmp_path / "test-ca.pem"
    ca_file.write_text("test certificate")

    monkeypatch.setenv("CERTX_CA_BUNDLE_TEST", str(ca_file))

    assert get_ca_bundle_path("TEST") == str(ca_file.resolve())


def test_unconfigured_ca_bundle_is_rejected(monkeypatch):
    monkeypatch.delenv("CERTX_CA_BUNDLE_UNKNOWN", raising=False)

    with pytest.raises(ValueError):
        get_ca_bundle_path("UNKNOWN")


def test_invalid_ca_bundle_id_is_rejected():
    with pytest.raises(ValueError):
        get_ca_bundle_path("../outside")

def test_missing_custom_ca_bundle_file_is_rejected(monkeypatch, tmp_path):
    missing_file = tmp_path / "missing-ca.pem"

    monkeypatch.setenv(
        "CERTX_CA_BUNDLE_MISSING",
        str(missing_file),
    )

    with pytest.raises(ValueError, match="does not exist"):
        get_ca_bundle_path("MISSING")


def test_custom_ca_bundle_directory_is_rejected(monkeypatch, tmp_path):
    ca_directory = tmp_path / "ca-directory"
    ca_directory.mkdir()

    monkeypatch.setenv(
        "CERTX_CA_BUNDLE_DIRECTORY",
        str(ca_directory),
    )

    with pytest.raises(ValueError, match="not a file"):
        get_ca_bundle_path("DIRECTORY")


@pytest.mark.parametrize("bundle_id", [None, 123, [], {}])
def test_invalid_ca_bundle_id_types_are_rejected(bundle_id):
    if bundle_id is None:
        return

    with pytest.raises(ValueError, match="must be a string"):
        get_ca_bundle_path(bundle_id)
