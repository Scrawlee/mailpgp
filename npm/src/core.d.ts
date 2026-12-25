/**
 * - `sealed`: encrypted end to end.
 * - `not-proton`: untouched, Proton does not receive the mail of this domain.
 * - `no-key`: untouched, Proton has no usable key for this address.
 * - `lookup-failed`: untouched, the DNS or the key server did not answer.
 */
export type Status = 'sealed' | 'not-proton' | 'no-key' | 'lookup-failed';

export interface Sealed {
	/** Encrypted, or the original message if there was no key. */
	message: Uint8Array;
	status: Status;
}

export interface Options {
	/** A DNS-over-HTTPS server that answers in JSON. Default: Cloudflare's. */
	dnsServer?: string;
	/** Default: Proton's key server. */
	keyServer?: string;
	fetch?: typeof globalThis.fetch;
}

export interface Sealer {
	/**
	 * Encrypts a message (RFC 5322) if its recipient, a bare address, has a key at
	 * Proton. A message is encrypted for one recipient: call this once for each.
	 */
	seal(message: Uint8Array | string, recipient: string): Promise<Sealed>;
}

export class MailpgpError extends Error {
	code: 'invalid-address' | 'invalid-message' | 'already-encrypted' | 'unusable-key' | 'encryption';
	constructor(code: string, message: string);
}

/** A sealer remembers the keys it finds: keep one for the whole program. */
export function createSealer(module: WebAssembly.Module, options?: Options): Promise<Sealer>;
