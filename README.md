# mailpgp

Encrypts the mail your server sends, end to end, when its recipient is on Proton Mail.

Sign-in links, invoices and medical results cross several mail servers in clear. Proton publishes a key for every address it hosts, so a message to one of them can be encrypted before it leaves your server. The recipient has nothing to do: Proton shows it like any other mail, with a lock.

```js
import { seal } from 'mailpgp';

const { message, status } = await seal(rawMessage, 'someone@proton.me');
// status: 'sealed'. Send `message` instead of `rawMessage`.
```

It takes a finished message, as any mail library writes it, and returns a message. For a recipient who is not on Proton, it comes back untouched. Packages for [JavaScript](#javascript), [Python](#python), [Go](#go) and [Rust](#rust) run the same code.

This project is not affiliated with Proton.

## What it does

- **Finds the key** on Proton's public key server, for Proton's own domains and for custom domains hosted there.
- **Keeps your other recipients private.** An address is only sent to Proton when Proton already receives its mail. For another domain, the DNS is asked for its mail servers, and that is all.
- **Encrypts everything but the headers**: text, HTML and attachments become one PGP/MIME part ([RFC 3156](https://www.rfc-editor.org/rfc/rfc3156)).
- **Refuses bad keys**: expired, revoked, not made for encryption, or with a forged signature.
- **Remembers** keys for an hour and domains for a day. After a failure, it asks again a minute later.

## What it does not do

- **The subject is not encrypted**, nor are the sender, the recipient and the date. Keep secrets out of the subject.
- **It does not sign.** The lock says that nobody read the message on its way, not who wrote it: that is still the job of SPF, DKIM and DMARC. Add the DKIM signature after sealing.
- **It trusts Proton and the DNS server** for the right key, as anyone who writes to a Proton address does.
- **It does not tell whether an address exists**: Proton also answers with a key for addresses that do not.

## The status

| `status` | The message | |
|---|---|---|
| `sealed` | encrypted | |
| `not-proton` | untouched | Proton does not receive the mail of this domain, or not all of it |
| `no-key` | untouched | Proton has no usable key for this address |
| `lookup-failed` | untouched | The DNS or the key server did not answer within 5 seconds |

By default a mail that cannot be encrypted still leaves, in clear, as it would have without mailpgp. If it must not, check `status` before sending.

A message is encrypted for one recipient. With several, seal and send one copy to each.

An address must be bare: `someone@proton.me`, not `Someone <someone@proton.me>`. A wrong address, a message without headers and a message already encrypted are errors, with a code: `invalid-address`, `invalid-message`, `already-encrypted`.

## JavaScript

```sh
npm install mailpgp
```

With [Nodemailer](https://nodemailer.com), compose first, then send the result as it is:

```js
import nodemailer from 'nodemailer';
import { seal } from 'mailpgp';

const composer = nodemailer.createTransport({ streamTransport: true, buffer: true });
const smtp = nodemailer.createTransport('smtps://user:password@smtp.example.com');

async function send(mail) {
	const composed = await composer.sendMail(mail);
	const { message } = await seal(composed.message, mail.to);
	await smtp.sendMail({
		envelope: { from: mail.from, to: mail.to },
		raw: Buffer.from(message),
	});
}
```

It has no dependencies: the code is WebAssembly. It is made for servers: Node 20 and later, and other runtimes with `fetch`. Those that only accept compiled modules, such as Cloudflare Workers, load it themselves:

```js
import module from 'mailpgp/mailpgp.wasm';
import { createSealer } from 'mailpgp/core';

const sealer = await createSealer(module);
const { message, status } = await sealer.seal(rawMessage, recipient);
```

## Python

```sh
pip install mailpgp
```

```python
import smtplib
from email.message import EmailMessage

import mailpgp

mail = EmailMessage()
mail["From"] = "shop@example.com"
mail["To"] = "someone@proton.me"
mail["Subject"] = "Your order"
mail.set_content("...")

sealed = mailpgp.seal(mail, "someone@proton.me")
with smtplib.SMTP_SSL("smtp.example.com") as smtp:
    smtp.login("user", "password")
    smtp.sendmail("shop@example.com", "someone@proton.me", sealed.message)
```

`seal` takes an `EmailMessage` or bytes. In async code: `await asyncio.to_thread(mailpgp.seal, mail, recipient)`. It is a compiled extension, typed, for Python 3.10 and later.

## Go

```sh
go get github.com/scrawlee/mailpgp/go
```

```go
import mailpgp "github.com/scrawlee/mailpgp/go"

sealer, err := mailpgp.New(mailpgp.Options{}) // once
// ...
mail, err := sealer.Seal(ctx, message, "someone@proton.me")
if err != nil {
	return err
}
err = smtp.SendMail(server, auth, from, []string{"someone@proton.me"}, mail.Message)
```

No cgo: the code is embedded as WebAssembly and run by [wazero](https://wazero.io), its only dependency. A `Sealer` can be used by several goroutines.

## Rust

```sh
cargo add mailpgp
```

With [lettre](https://lettre.rs):

```rust
let sealer = mailpgp::Sealer::new()?; // once
// ...
let mail = sealer.seal(&message.formatted(), "someone@proton.me").await?;
transport.send_raw(message.envelope(), &mail.message).await?;
```

TLS is [rustls](https://github.com/rustls/rustls); for the system's: `default-features = false, features = ["client", "native-tls"]`. Without the `client` feature there is no HTTP at all: `Directory` says which requests to make, and `seal_message` encrypts.

## Options

| JavaScript, Python, Go | |
|---|---|
| `dnsServer`, `dns_server`, `DNSServer` | A DNS-over-HTTPS server that answers in JSON. Default: Cloudflare's |
| `keyServer`, `key_server`, `KeyServer` | Default: Proton's |

They are given to `createSealer`, `Sealer` and `New`. In Rust, see `Config`.

## Contributing

```sh
cargo test                                        # the encryption and the lookup
cargo test -- --ignored                           # the same against Proton's servers
(cd npm && npm install && npm run build && npm test)  # also writes the WebAssembly the Go module embeds
(cd go && go test ./...)
pip install ./python pytest && pytest --import-mode=importlib python/tests
```

The tests decrypt with other implementations: OpenPGP.js, which Proton maintains, and GnuPG. The WebAssembly needs `rustup target add wasm32-wasip1`.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

MIT
