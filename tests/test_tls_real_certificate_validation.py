import socket
import ssl
import threading

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import certx.scanner.tls_scanner as scanner


def create_test_certificates(directory, hostname):
    now = datetime.now(timezone.utc)

    ca_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "CertX Test CA")
    ])

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    server_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, hostname)
    ])

    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(hostname)
            ]),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.SERVER_AUTH
            ]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = directory / "test-ca.pem"
    cert_path = directory / "server-cert.pem"
    key_path = directory / "server-key.pem"

    ca_path.write_bytes(
        ca_cert.public_bytes(
            x509.Encoding.PEM
        ) if hasattr(x509, "Encoding")
        else ca_cert.public_bytes(
            __import__(
                "cryptography.hazmat.primitives.serialization",
                fromlist=["Encoding"],
            ).Encoding.PEM
        )
    )

    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    cert_path.write_bytes(server_cert.public_bytes(Encoding.PEM))

    key_path.write_bytes(
        server_key.private_bytes(
            Encoding.PEM,
            PrivateFormat.TraditionalOpenSSL,
            NoEncryption(),
        )
    )

    return ca_path, cert_path, key_path


def start_tls_server(cert_path, key_path):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)

    port = listener.getsockname()[1]

    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(
        certfile=str(cert_path),
        keyfile=str(key_path),
    )

    def serve():
        try:
            connection, _ = listener.accept()

            try:
                with server_context.wrap_socket(
                    connection,
                    server_side=True,
                ):
                    pass
            except (ssl.SSLError, OSError):
                pass

        except (socket.timeout, OSError):
            pass
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    return port, thread


def configure_local_resolution(monkeypatch, port):
    monkeypatch.setattr(
        scanner,
        "resolve_public_addresses",
        lambda hostname, requested_port: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                ("127.0.0.1", port),
            )
        ],
    )


def test_trusted_test_ca_is_accepted(monkeypatch, tmp_path):
    ca_path, cert_path, key_path = create_test_certificates(
        tmp_path,
        "localhost",
    )

    monkeypatch.setenv(
        "CERTX_CA_BUNDLE_TEST",
        str(ca_path),
    )

    port, thread = start_tls_server(cert_path, key_path)
    configure_local_resolution(monkeypatch, port)

    try:
        result = scanner.scan_certificate(
            "localhost",
            port=port,
            ca_bundle_id="TEST",
        )

        assert result["scan_status"] == "SUCCESS"
        assert result["tls"]["certificate_verified"] is True
        assert result["tls"]["hostname_verified"] is True
        assert result["tls"]["protocol"] in ("TLSv1.2", "TLSv1.3")
    finally:
        thread.join(timeout=6)


def test_untrusted_test_ca_is_rejected(monkeypatch, tmp_path):
    _, cert_path, key_path = create_test_certificates(
        tmp_path,
        "localhost",
    )

    port, thread = start_tls_server(cert_path, key_path)
    configure_local_resolution(monkeypatch, port)

    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            scanner.scan_certificate(
                "localhost",
                port=port,
            )
    finally:
        thread.join(timeout=6)


def test_hostname_mismatch_is_rejected(monkeypatch, tmp_path):
    ca_path, cert_path, key_path = create_test_certificates(
        tmp_path,
        "wrong.example",
    )

    monkeypatch.setenv(
        "CERTX_CA_BUNDLE_TEST",
        str(ca_path),
    )

    port, thread = start_tls_server(cert_path, key_path)
    configure_local_resolution(monkeypatch, port)

    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            scanner.scan_certificate(
                "localhost",
                port=port,
                ca_bundle_id="TEST",
            )
    finally:
        thread.join(timeout=6)
