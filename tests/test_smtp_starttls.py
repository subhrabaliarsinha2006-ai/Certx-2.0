import pytest

from certx.scanner.tls_scanner import (
    establish_smtp_starttls,
    read_smtp_response,
)


class FakeSMTPConnection:
    def __init__(self, responses):
        self.responses = list(responses)
        self.commands = []

    def recv(self, size):
        if not self.responses:
            return b""

        current = self.responses[0]
        chunk = current[:size]
        self.responses[0] = current[size:]

        if not self.responses[0]:
            self.responses.pop(0)

        return chunk

    def sendall(self, data):
        self.commands.append(data)


def test_read_smtp_response():
    connection = FakeSMTPConnection([b"220 mail.example.com Ready\r\n"])

    code, lines = read_smtp_response(connection)

    assert code == 220
    assert lines == ["220 mail.example.com Ready"]


def test_read_multiline_smtp_response():
    connection = FakeSMTPConnection([
        b"250-mail.example.com\r\n",
        b"250-STARTTLS\r\n",
        b"250 OK\r\n",
    ])

    code, lines = read_smtp_response(connection)

    assert code == 250
    assert len(lines) == 3


def test_smtp_starttls_success():
    connection = FakeSMTPConnection([
        b"220 mail.example.com Ready\r\n",
        b"250-mail.example.com\r\n",
        b"250 STARTTLS\r\n",
        b"220 Ready to start TLS\r\n",
    ])

    assert establish_smtp_starttls(
        connection,
        "mail.example.com",
    ) is True

    assert connection.commands == [
        b"EHLO certx-monitor.invalid\r\n",
        b"STARTTLS\r\n",
    ]


def test_reject_invalid_smtp_greeting():
    connection = FakeSMTPConnection([
        b"500 Invalid greeting\r\n",
    ])

    with pytest.raises(OSError):
        establish_smtp_starttls(connection, "mail.example.com")


def test_reject_failed_ehlo():
    connection = FakeSMTPConnection([
        b"220 Ready\r\n",
        b"500 EHLO rejected\r\n",
    ])

    with pytest.raises(OSError):
        establish_smtp_starttls(connection, "mail.example.com")


def test_reject_refused_starttls():
    connection = FakeSMTPConnection([
        b"220 Ready\r\n",
        b"250-mail.example.com\r\n",
        b"250 STARTTLS\r\n",
        b"454 TLS unavailable\r\n",
    ])

    with pytest.raises(OSError):
        establish_smtp_starttls(connection, "mail.example.com")
