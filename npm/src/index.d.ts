import type { Options, Sealed, Sealer } from './core.js';

export { MailpgpError, type Options, type Sealed, type Sealer, type Status } from './core.js';

/**
 * Encrypts a message (RFC 5322) if its recipient, a bare address, has a key at
 * Proton. A message is encrypted for one recipient: call this once for each.
 */
export function seal(message: Uint8Array | string, recipient: string): Promise<Sealed>;

/** A sealer with its own settings and memory. */
export function createSealer(options?: Options): Promise<Sealer>;
