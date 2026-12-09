
import socket
import ssl
import ipaddress
import hashlib
import certifi

from datetime import datetime, timezone
from time import perf_counter

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa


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
            raise ValueError("Private or reserved IP addresses are not allowed.")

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
            or not all(char.isalnum() or char == "-" for char in label)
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
        raise OSError(f"DNS resolution failed: {error}")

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


def scan_certificate(hostname, port=443, timeout=10):

    hostname = validate_hostname(hostname)

    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Invalid port number.")

    addresses = resolve_public_addresses(hostname, port)

    context = ssl.create_default_context(
        cafile=certifi.where()
    )

    connection = None
    tls = None

    try:

        family, socktype, protocol, sockaddr = addresses[0]

        connection = socket.socket(
            family,
            socktype,
            protocol
        )

        connection.settimeout(timeout)

        connection.connect(sockaddr)

        handshake_start = perf_counter()

        tls = context.wrap_socket(
            connection,
            server_hostname=hostname
        )

        handshake_latency_ms = (
            perf_counter() - handshake_start
        ) * 1000

        certificate_data = tls.getpeercert(binary_form=True)

        certificate = x509.load_der_x509_certificate(
            certificate_data
        )

        now = datetime.now(timezone.utc)

        issued = certificate.not_valid_before_utc
        expiry = certificate.not_valid_after_utc

        days_remaining = (expiry - now).days

        fingerprint_sha256 = hashlib.sha256(
            certificate_data
        ).hexdigest()

        subject_alternative_names = (
            extract_subject_alternative_names(certificate)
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

        key_size = getattr(public_key, "key_size", None)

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
            "certificate": {
                "subject": certificate.subject.rfc4514_string(),
                "issuer": certificate.issuer.rfc4514_string(),
                "serial_number": str(certificate.serial_number),
                "fingerprint_sha256": fingerprint_sha256,
                "subject_alternative_names": subject_alternative_names,
                "issued_at": issued.isoformat(),
                "expires_at": expiry.isoformat(),
                "days_remaining": days_remaining,
                "expiry_status": status
            },
            "tls": {
                "protocol": tls.version(),
                "cipher": cipher_info[0] if cipher_info else None,
                "handshake_latency_ms": round(handshake_latency_ms, 3),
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
