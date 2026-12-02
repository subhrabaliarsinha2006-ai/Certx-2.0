
import pytest

import socket

from certx.scanner.tls_scanner import (
    validate_hostname,
    resolve_public_addresses
)


def test_valid_public_hostname():
    assert validate_hostname("www.python.org") == "www.python.org"


def test_reject_localhost_ip():
    with pytest.raises(ValueError):
        validate_hostname("127.0.0.1")


def test_reject_private_ip():
    with pytest.raises(ValueError):
        validate_hostname("192.168.1.1")


def test_reject_loopback_ipv6():
    with pytest.raises(ValueError):
        validate_hostname("::1")


def test_reject_hostname_with_protocol():
    with pytest.raises(ValueError):
        validate_hostname("https://example.com")


def test_reject_hostname_with_path():
    with pytest.raises(ValueError):
        validate_hostname("example.com/path")


def test_reject_hostname_with_spaces():
    with pytest.raises(ValueError):
        validate_hostname("example .com")


def test_reject_invalid_hostname_label():
    with pytest.raises(ValueError):
        validate_hostname("-example.com")


def test_reject_private_dns_resolution(monkeypatch):

    def mock_getaddrinfo(hostname, port, type):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.168.1.10", port)
            )
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        mock_getaddrinfo
    )

    with pytest.raises(ValueError):
        resolve_public_addresses("example.com", 443)


def test_reject_mixed_public_and_private_dns(monkeypatch):

    def mock_getaddrinfo(hostname, port, type):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", port)
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.168.1.10", port)
            )
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        mock_getaddrinfo
    )

    with pytest.raises(ValueError):
        resolve_public_addresses("example.com", 443)
