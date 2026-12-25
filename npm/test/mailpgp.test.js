import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import nodemailer from 'nodemailer';
import * as openpgp from 'openpgp';
import { createSealer, MailpgpError } from 'mailpgp';

const MAIL = 'From: a@example.com\r\nTo: bob@proton.me\r\nSubject: Hi\r\nContent-Type: text/plain\r\n\r\nthe secret link\r\n';
let privateKey;
let publicKey;

before(async () => {
	const armored = await openpgp.generateKey({ userIDs: [{ email: 'bob@proton.me' }] });
	privateKey = await openpgp.readPrivateKey({ armoredKey: armored.privateKey });
	publicKey = armored.publicKey;
});

/** A fetch that answers from a list of [part of the URL, status, body]. */
function server(...answers) {
	const urls = [];
	const fetch = async (url) => {
		urls.push(url);
		const [, status, body] = answers.find(([part]) => url.includes(part)) ?? assert.fail(url);
		if (status === 0) throw new TypeError('fetch failed');
		return new Response(body, { status });
	};
	return { urls, fetch };
}

/** Decrypts as Proton does, with OpenPGP.js. */
async function open(message) {
	const text = Buffer.from(message).toString();
	const [armoredMessage] = text.match(/-----BEGIN PGP MESSAGE-----.*-----END PGP MESSAGE-----/s);
	const { data } = await openpgp.decrypt({
		message: await openpgp.readMessage({ armoredMessage }),
		decryptionKeys: privateKey,
		format: 'binary',
	});
	return Buffer.from(data).toString();
}

test('a Proton address', async () => {
	const { urls, fetch } = server(['bob%40proton.me', 200, publicKey]);
	const sealer = await createSealer({ fetch });
	const mail = await sealer.seal(MAIL, 'Bob@proton.me');
	assert.equal(mail.status, 'sealed');
	assert.doesNotMatch(Buffer.from(mail.message).toString(), /secret link/);
	assert.equal(await open(mail.message), 'Content-Type: text/plain\r\n\r\nthe secret link\r\n');

	const again = await sealer.seal(MAIL, 'bob@proton.me');
	assert.equal(urls.length, 1, 'the key is remembered');
	assert.notDeepEqual(again.message, mail.message);
});

test('the other outcomes leave the message as it was', async () => {
	const mx = (data) => JSON.stringify({ Status: 0, Answer: [{ type: 15, data }] });
	for (const [status, ...answers] of [
		['not-proton', ['dns-query', 200, mx('1 aspmx.l.google.com.')]],
		['no-key', ['dns-query', 200, mx('10 mail.protonmail.ch.')], ['pks/lookup', 404, 'No key found']],
		['lookup-failed', ['dns-query', 0, '']],
		['lookup-failed', ['dns-query', 200, mx('10 mail.protonmail.ch.')], ['pks/lookup', 200, 'a'.repeat(300_000)]],
	]) {
		const { fetch } = server(...answers);
		const mail = await (await createSealer({ fetch })).seal(MAIL, 'ann@example.com');
		assert.equal(mail.status, status);
		assert.equal(Buffer.from(mail.message).toString(), MAIL);
	}
});

test('errors have a code', async () => {
	const sealer = await createSealer(server(['pks/lookup', 200, publicKey]));
	const fails = (code) => (e) => e instanceof MailpgpError && e.code === code;
	await assert.rejects(sealer.seal(MAIL, 'Bob <bob@proton.me>'), fails('invalid-address'));
	await assert.rejects(sealer.seal('hello', 'bob@proton.me'), fails('invalid-message'));
	const { message } = await sealer.seal(MAIL, 'bob@proton.me');
	await assert.rejects(sealer.seal(message, 'bob@proton.me'), fails('already-encrypted'));
});

test('a large message from nodemailer', async () => {
	const composer = nodemailer.createTransport({ streamTransport: true, buffer: true });
	const { message } = await composer.sendMail({
		from: 'a@example.com',
		to: 'bob@proton.me',
		subject: 'Été',
		text: 'the secret link',
		attachments: [{ filename: 'a.bin', content: Buffer.alloc(3_000_000, 'x') }],
	});
	const sealer = await createSealer(server(['pks/lookup', 200, publicKey]));
	const mail = await sealer.seal(message, 'bob@proton.me');
	assert.match(Buffer.from(mail.message).toString('latin1'), /^From: a@example.com\r\n/);
	const inside = await open(mail.message);
	assert.ok(inside.startsWith('Content-Type: multipart/mixed'));
	assert.ok(message.toString().replaceAll('\r\n', '\n').endsWith(inside.split('\r\n\r\n').slice(1).join('\r\n\r\n').replaceAll('\r\n', '\n')));
});
