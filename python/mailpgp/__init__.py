"""Encrypts outgoing mail end to end when its recipient is on Proton Mail."""

from __future__ import annotations

import http.client
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import EmailMessage, Message
from email.policy import SMTP
from typing import Literal

__all__ = ["MailpgpError", "Sealed", "Sealer", "Status", "seal"]

Status = Literal["sealed", "not-proton", "no-key", "lookup-failed"]
"""What happened to a message. All but ``sealed`` leave it untouched.

``not-proton``: Proton does not receive the mail of this domain.
``no-key``: Proton has no usable key for this address.
``lookup-failed``: the DNS or the key server did not answer.
"""


class MailpgpError(ValueError):
    """A message or an address that cannot be handled; ``code`` says why."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


# Raises MailpgpError, so it comes after it.
from . import _core  # noqa: E402

_MAX_ANSWER = 256 * 1024
_TIMEOUT = 5


@dataclass(frozen=True)
class Sealed:
    message: bytes
    """Encrypted, or the original message if there was no key."""
    status: Status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: object) -> None:
        return None


class Sealer:
    """Seals messages, and remembers the keys it finds: keep one for the whole program.

    It can be used from several threads.
    """

    def __init__(self, *, dns_server: str | None = None, key_server: str | None = None) -> None:
        self._directory = _core.Directory(dns_server, key_server)
        self._http = urllib.request.build_opener(_NoRedirect)

    def seal(self, message: bytes | Message, recipient: str) -> Sealed:
        """Encrypts ``message`` if ``recipient``, a bare address, has a key at Proton.

        A message is encrypted for one recipient: call this once for each.
        """
        if isinstance(message, EmailMessage):
            message = message.as_bytes(policy=message.policy + SMTP)
        elif isinstance(message, Message):
            message = message.as_bytes()
        while True:
            step = self._directory.next(recipient)
            if isinstance(step, _core.Key):
                return Sealed(step.seal(message), "sealed")
            if not isinstance(step, _core.Request):
                return Sealed(message, step)
            self._directory.answer(step, *self._get(step))

    def _get(self, request: _core.Request) -> tuple[int | None, bytes | None]:
        headers = {"Accept": request.accept, "User-Agent": "mailpgp"}
        asked = urllib.request.Request(request.url, headers=headers)
        try:
            with self._http.open(asked, timeout=_TIMEOUT) as response:
                # One byte more than allowed: the answer is then refused.
                return response.status, response.read(_MAX_ANSWER + 1)
        except urllib.error.HTTPError as error:
            error.close()
            return error.code, b""
        except (OSError, http.client.HTTPException):
            return None, None


_shared: Sealer | None = None
_lock = threading.Lock()


def seal(message: bytes | Message, recipient: str) -> Sealed:
    """:meth:`Sealer.seal`, with a sealer shared by the whole program."""
    global _shared
    with _lock:
        _shared = _shared or Sealer()
    return _shared.seal(message, recipient)
