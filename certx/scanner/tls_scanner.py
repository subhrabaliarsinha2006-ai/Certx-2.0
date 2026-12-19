
import hashlib
import ipaddress
import socket
import ssl

from datetime import datetime, timezone
from time import perf_counter

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa

from certx.scanner.ca_registry import get_ca_bundle_path


SUPPORTED_CONNECTION_MODES = {"TLS", "STARTTLS"}
SUPPORTED_STARTTLS_PROTOCOLS = {"NONE", "SMTP"}


def validate_hostname(hostname):

    if not isinstance(hostname, str):
        raise ValueError("Hostname must be a string.")

    hostname = hostname.strip().lower()

    if not hostname or len(hostname) > 253:
        raise ValueError("Invalid hostname.")

    if any(char in hostname for char in "/\\@?#"):
        raise ValueError("Invalid hostname format.")

    if any(char.isspace() for char in hostname):
        raise ValueError("Hostname cannot contain spaces.")

    hostname = hostname.rstrip(".")

    if not hostname:
        raise ValueError("Invalid hostname.")

    try:
        ip = ipaddress.ip_address(hostname)

        if not ip.is_global:
            raise ValueError(
                "Private or reserved IP addresses are not allowed."
            )

        return hostname

    except ValueError as error:
        if "not allowed" in str(error):
            raise

    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Invalid hostname.")

    labels = hostname.split(".")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or not label[0].isalnum()
            or not label[-1].isalnum()
            or not all(
                char.isalnum() or char == "-"
                for char in label
            )
        ):
            raise ValueError("Invalid hostname format.")

    return hostname


def resolve_public_addresses(hostname, port):

    try:
        addresses = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM
        )

    except socket.gaierror as error:
        raise OSError(
            f"DNS resolution failed: {error}"
        )

    if not addresses:
        raise OSError("No network addresses found.")

    validated_addresses = []

    for family, socktype, protocol, canonname, sockaddr in addresses:

        ip = ipaddress.ip_address(sockaddr[0])

        if not ip.is_global:
            raise ValueError(
                "Hostname resolves to a private or reserved IP address."
            )

        validated_addresses.append(
            (family, socktype, protocol, sockaddr)
        )

    return validated_addresses


def extract_subject_alternative_names(certificate):

    dns_names = []
    ip_addresses = []
    extension_present = True

    try:
        san_extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )

        for name in san_extension.value:

            if isinstance(name, x509.DNSName):
                dns_names.append(name.value)

            elif isinstance(name, x509.IPAddress):
                ip_addresses.append(str(name.value))

    except x509.ExtensionNotFound:
        extension_present = False

    return {
        "extension_present": extension_present,
        "dns_names": sorted(set(dns_names)),
        "ip_addresses": sorted(set(ip_addresses))
    }


def create_ssl_context(ca_bundle_id=None):

    ca_path = get_ca_bundle_path(ca_bundle_id)

    return ssl.create_default_context(
        cafile=ca_path
    )


def connect_to_public_address(address, timeout):

    family, socktype, protocol, sockaddr = address

    connection = socket.socket(
        family,
        socktype,
        protocol
    )

    connection.settimeout(timeout)

    try:
        connection.connect(sockaddr)
        return connection

    except Exception:
        connection.close()
        raise


def read_smtp_response(connection, max_lines=100):

    response_lines = []
    expected_code = None

    for _ in range(max_lines):

        data = bytearray()

        while True:

            chunk = connection.recv(1)

            if not chunk:
                raise OSError(
                    "SMTP server closed the connection."
                )

            data.extend(chunk)

            if chunk == b"\n":
                break

            if len(data) > 8192:
                raise OSError(
                    "SMTP response line is too long."
                )

        line = bytes(data).decode(
            "ascii",
            errors="replace"
        ).rstrip("\r\n")

        response_lines.append(line)

        if (
            len(line) < 4
            or not line[:3].isdigit()
            or line[3] not in (" ", "-")
        ):
            raise OSError("Invalid SMTP response.")

        response_code = int(line[:3])

        if expected_code is None:
            expected_code = response_code

        elif response_code != expected_code:
            raise OSError(
                "Inconsistent SMTP multiline response code."
            )

        if line[3] == " ":
            return response_code, response_lines

    raise OSError(
        "SMTP response contains too many lines."
    )


def send_smtp_command(connection, command):

    connection.sendall(
        command.encode("ascii") + b"\r\n"
    )

    return read_smtp_response(connection)


def establish_smtp_starttls(connection, hostname=None):

    # Validate SMTP greeting.
    code, _ = read_smtp_response(connection)

    if code != 220:
        raise OSError(
            "SMTP server did not provide a ready greeting."
        )

    # Request SMTP server capabilities.
    code, ehlo_response = send_smtp_command(
        connection,
        "EHLO certx-monitor.invalid"
    )

    if code != 250:
        raise OSError(
            "SMTP EHLO negotiation failed."
        )

    # Verify that STARTTLS is advertised.
    capabilities = [
        line[4:].strip().upper()
        for line in ehlo_response
        if len(line) >= 4
    ]

    starttls_supported = any(
        capability == "STARTTLS"
        or capability.startswith("STARTTLS ")
        for capability in capabilities
    )

    if not starttls_supported:
        raise OSError(
            "SMTP server does not advertise STARTTLS."
        )

    # Request the TLS upgrade.
    code, _ = send_smtp_command(
        connection,
        "STARTTLS"
    )

    if code != 220:
        raise OSError(
            "SMTP server rejected STARTTLS."
        )

    return True


def scan_certificate(
    hostname,
    port=443,
    timeout=10,
    connection_mode="TLS",
    starttls_protocol="NONE",
    ca_bundle_id=None
):

    hostname = validate_hostname(hostname)

    if (
        isinstance(port, bool)
        or not isinstance(port, int)
        or not 1 <= port <= 65535
    ):
        raise ValueError("Invalid port number.")

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout <= 0
    ):
        raise ValueError(
            "Timeout must be positive."
        )

    connection_mode = str(
        connection_mode
    ).strip().upper()

    starttls_protocol = str(
        starttls_protocol
    ).strip().upper()

    if connection_mode not in SUPPORTED_CONNECTION_MODES:
        raise ValueError(
            "Unsupported connection mode."
        )

    if starttls_protocol not in SUPPORTED_STARTTLS_PROTOCOLS:
        raise ValueError(
            "Unsupported STARTTLS protocol."
        )

    if (
        connection_mode == "TLS"
        and starttls_protocol != "NONE"
    ):
        raise ValueError(
            "Direct TLS connections must use STARTTLS protocol NONE."
        )

    if (
        connection_mode == "STARTTLS"
        and starttls_protocol != "SMTP"
    ):
        raise ValueError(
            "Currently only SMTP STARTTLS is supported."
        )

    addresses = resolve_public_addresses(
        hostname,
        port
    )

    context = create_ssl_context(
        ca_bundle_id
    )

    connection = None
    tls = None

    try:

        connection = connect_to_public_address(
            addresses[0],
            timeout
        )

        if connection_mode == "STARTTLS":

            establish_smtp_starttls(
                connection,
                hostname
            )

        handshake_start = perf_counter()

        tls = context.wrap_socket(
            connection,
            server_hostname=hostname
        )

        handshake_latency_ms = (
            perf_counter() - handshake_start
        ) * 1000

        certificate_data = tls.getpeercert(
            binary_form=True
        )

        certificate = x509.load_der_x509_certificate(
            certificate_data
        )

        now = datetime.now(timezone.utc)

        issued = certificate.not_valid_before_utc
        expiry = certificate.not_valid_after_utc

        days_remaining = (
            expiry - now
        ).days

        fingerprint_sha256 = hashlib.sha256(
            certificate_data
        ).hexdigest()

        subject_alternative_names = (
            extract_subject_alternative_names(
                certificate
            )
        )

        public_key = certificate.public_key()

        if isinstance(public_key, rsa.RSAPublicKey):
            algorithm = "RSA"

        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            algorithm = "ECC"

        elif isinstance(public_key, dsa.DSAPublicKey):
            algorithm = "DSA"

        else:
            algorithm = type(public_key).__name__

        key_size = getattr(
            public_key,
            "key_size",
            None
        )

        if days_remaining < 0:
            status = "EXPIRED"

        elif days_remaining <= 15:
            status = "CRITICAL"

        elif days_remaining <= 30:
            status = "WARNING"

        else:
            status = "HEALTHY"

        cipher_info = tls.cipher()

        return {
            "hostname": hostname,
            "port": port,
            "connection_mode": connection_mode,
            "starttls_protocol": starttls_protocol,
            "ca_bundle_id": ca_bundle_id,

            "certificate": {
                "subject": certificate.subject.rfc4514_string(),
                "issuer": certificate.issuer.rfc4514_string(),
                "serial_number": str(
                    certificate.serial_number
                ),
                "fingerprint_sha256": fingerprint_sha256,
                "subject_alternative_names": (
                    subject_alternative_names
                ),
                "issued_at": issued.isoformat(),
                "expires_at": expiry.isoformat(),
                "days_remaining": days_remaining,
                "expiry_status": status
            },

            "tls": {
                "protocol": tls.version(),
                "cipher": (
                    cipher_info[0]
                    if cipher_info
                    else None
                ),
                "handshake_latency_ms": round(
                    handshake_latency_ms,
                    3
                ),
                "certificate_verified": True,
                "hostname_verified": True
            },

            "public_key": {
                "algorithm": algorithm,
                "key_size": key_size
            },

            "scan_status": "SUCCESS",
            "scanned_at": now.isoformat()
        }

    finally:

        if tls is not None:
            tls.close()

        elif connection is not None:
            connection.close()
