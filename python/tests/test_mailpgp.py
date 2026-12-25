import json
import shutil
import subprocess
import threading
from email import message_from_bytes
from email.message import EmailMessage
from email.policy import SMTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import mailpgp
import pytest

MAIL = b"From: a@example.com\r\nTo: bob@proton.me\r\nSubject: Hi\r\n\r\nthe secret link\r\n"


@pytest.fixture(scope="session")
def gpg(tmp_path_factory):
    if not shutil.which("gpg"):
        pytest.skip("needs gpg")
    # A short path: gpg puts a socket there.
    home = tmp_path_factory.mktemp("g")
    home.chmod(0o700)

    def run(*args, data=None):
        command = ["gpg", "--homedir", str(home), "--batch", "--passphrase", "", *args]
        return subprocess.run(command, input=data, capture_output=True, check=True).stdout

    run("--quick-gen-key", "bob@proton.me", "ed25519", "default", "never")
    fingerprint = run("--list-keys", "--with-colons").decode().split("fpr:::::::::")[1][:40]
    run("--quick-add-key", fingerprint, "cv25519", "encr", "never")
    yield run
    subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], check=False)


@pytest.fixture
def server():
    """Answers /dns and /keys with what is in `answers`."""
    answers, seen = {}, []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            status, body = answers[self.path.split("?")[0]]
            self.send_response(status)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_port}"
    sealer = mailpgp.Sealer(dns_server=f"{url}/dns", key_server=f"{url}/keys")
    yield sealer, answers, seen
    httpd.shutdown()
    httpd.server_close()


def mx(record):
    return 200, json.dumps({"Status": 0, "Answer": [{"type": 15, "data": record}]}).encode()


def test_a_proton_address(server, gpg):
    sealer, answers, seen = server
    answers["/keys"] = 200, gpg("--armor", "--export")
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = "a@example.com", "bob@proton.me", "Été"
    mail.set_content("the secret link")
    mail.add_attachment(b"\0" * 1_000_000, maintype="application", subtype="zip", filename="a.zip")

    sealed = sealer.seal(mail, "bob@proton.me")
    assert sealed.status == "sealed"
    assert b"secret" not in sealed.message
    assert b"\n" not in sealed.message.replace(b"\r\n", b"")
    outer = message_from_bytes(sealed.message, policy=SMTP)
    assert outer.get_content_type() == "multipart/encrypted"
    assert outer["Subject"] == "Été"
    version, encrypted = outer.iter_parts()
    assert version.get_content_type() == "application/pgp-encrypted"

    inner = message_from_bytes(gpg("--decrypt", data=encrypted.get_content()), policy=SMTP)
    assert inner.get_body().get_content().strip() == "the secret link"
    assert next(inner.iter_attachments()).get_content() == b"\0" * 1_000_000

    sealer.seal(MAIL, "BOB@proton.me")
    assert seen == ["/keys?op=get&search=bob%40proton.me"]


@pytest.mark.parametrize(
    ("status", "dns", "keys"),
    [
        ("not-proton", mx("1 aspmx.l.google.com."), None),
        ("no-key", mx("10 mail.protonmail.ch."), (404, b"No key found")),
        ("lookup-failed", (503, b""), None),
        ("lookup-failed", (302, b""), None),
        ("lookup-failed", mx("10 mail.protonmail.ch."), (200, b"a" * 300_000)),
    ],
)
def test_the_other_outcomes_leave_the_message_as_it_was(server, status, dns, keys):
    sealer, answers, seen = server
    answers.update({"/dns": dns, "/keys": keys})
    assert sealer.seal(MAIL, "ann@example.com") == mailpgp.Sealed(MAIL, status)
    assert len(seen) == (2 if keys else 1)


def test_no_answer():
    sealer = mailpgp.Sealer(key_server="http://127.0.0.1:1/")
    assert sealer.seal(MAIL, "bob@proton.me").status == "lookup-failed"


def test_errors_have_a_code(server, gpg):
    sealer, answers, _ = server
    answers["/keys"] = 200, gpg("--armor", "--export")
    sealed = sealer.seal(MAIL, "bob@proton.me").message
    for message, recipient, code in [
        (MAIL, "Bob <bob@proton.me>", "invalid-address"),
        (b"hello", "bob@proton.me", "invalid-message"),
        (sealed, "bob@proton.me", "already-encrypted"),
    ]:
        with pytest.raises(mailpgp.MailpgpError) as error:
            sealer.seal(message, recipient)
        assert error.value.code == code


@pytest.mark.parametrize("spoil", ["nothing", "revoke-key", "revoke-subkey", "expire-key", "expire-subkey"])
def test_a_revoked_or_expired_key_is_not_used(server, tmp_path_factory, spoil):
    if not shutil.which("gpg"):
        pytest.skip("needs gpg")
    home = tmp_path_factory.mktemp("g")
    home.chmod(0o700)

    def run(*args, data=None):
        command = ["gpg", "--homedir", str(home), "--batch", "--passphrase", "", *args]
        return subprocess.run(command, input=data, capture_output=True, check=True).stdout

    old = ("--faked-system-time", "20250101T000000")
    lasts = {"expire-key": ("30d", "never"), "expire-subkey": ("never", "30d")}
    key, subkey = lasts.get(spoil, ("never", "never"))
    run(*old, "--quick-gen-key", "bob@proton.me", "ed25519", "default", key)
    fingerprint = run("--list-keys", "--with-colons").decode().split("fpr:::::::::")[1][:40]
    run(*old, "--quick-add-key", fingerprint, "cv25519", "encr", subkey)
    if spoil == "revoke-key":
        revocation = (home / "openpgp-revocs.d" / f"{fingerprint}.rev").read_text()
        run("--import", data=revocation.replace(":-----BEGIN", "-----BEGIN").encode())
    if spoil == "revoke-subkey":
        edit = ["--yes", "--command-fd", "0", "--pinentry-mode", "loopback"]
        run(*edit, "--edit-key", fingerprint, data=b"key 1\nrevkey\ny\n0\n\ny\nsave\n")
    exported = run("--armor", "--export")
    subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], check=False)

    sealer, answers, _ = server
    answers["/keys"] = 200, exported
    expected = "sealed" if spoil == "nothing" else "no-key"
    assert sealer.seal(MAIL, "bob@proton.me").status == expected
