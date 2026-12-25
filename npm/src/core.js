// The sealer around a compiled WebAssembly module. The requests are made here.

const MAX_ANSWER = 256 * 1024;
const TIMEOUT = 5000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export class MailpgpError extends Error {
	name = 'MailpgpError';

	/** @param {string} code @param {string} message */
	constructor(code, message) {
		super(message);
		this.code = code;
	}
}

/** The few system calls the module needs: the time and random bytes. */
function system(memory) {
	const view = () => new DataView(memory().buffer);
	const BAD_FILE = 8;
	return {
		random_get(address, length) {
			for (let at = 0; at < length; at += 65536) {
				const size = Math.min(65536, length - at);
				crypto.getRandomValues(new Uint8Array(memory().buffer, address + at, size));
			}
			return 0;
		},
		clock_time_get(clock, _precision, address) {
			const ms = clock === 0 ? Date.now() : performance.now();
			view().setBigUint64(address, BigInt(Math.floor(ms * 1000)) * 1000n, true);
			return 0;
		},
		environ_sizes_get(count, size) {
			view().setUint32(count, 0, true);
			view().setUint32(size, 0, true);
			return 0;
		},
		environ_get: () => 0,
		// No file is open.
		fd_close: () => BAD_FILE,
		fd_fdstat_get: () => BAD_FILE,
		fd_filestat_get: () => BAD_FILE,
		fd_prestat_get: () => BAD_FILE,
		fd_prestat_dir_name: () => BAD_FILE,
		fd_read: () => BAD_FILE,
		fd_write: () => BAD_FILE,
		path_open: () => BAD_FILE,
		proc_exit(code) {
			throw new Error(`mailpgp: exit ${code}`);
		},
	};
}

/** An instance as a function: `call(name, ...parts)` returns bytes. */
async function instantiate(module) {
	const { exports } = await WebAssembly.instantiate(module, {
		wasi_snapshot_preview1: system(() => exports.memory),
	});
	exports._initialize();

	return (name, ...given) => {
		const parts = given.map((part) => (typeof part === 'string' ? encoder.encode(part) : part));
		const size = parts.reduce((sum, part) => sum + 4 + part.length, 0);
		const address = exports.mailpgp_alloc(size) >>> 0;
		const input = new Uint8Array(exports.memory.buffer, address, size);
		let at = 0;
		for (const part of parts) {
			new DataView(input.buffer, address + at).setUint32(0, part.length, true);
			input.set(part, at + 4);
			at += 4 + part.length;
		}
		const packed = BigInt.asUintN(64, exports[`mailpgp_${name}`](address, size));
		const [start, length] = [Number(packed >> 32n), Number(packed & 0xffffffffn)];
		const output = new Uint8Array(exports.memory.buffer, start, length).slice();
		exports.mailpgp_free(start, length);
		if (output[0] === 0) return output.subarray(1);
		const [, code, message] = decoder.decode(output.subarray(1)).match(/^(\S+) (.*)$/s);
		throw new MailpgpError(code, message);
	};
}

/** The status and body of a response, or nothing. */
async function request(fetch, url, accept) {
	try {
		const response = await fetch(url, {
			headers: { accept },
			redirect: 'manual',
			signal: AbortSignal.timeout(TIMEOUT),
		});
		const chunks = [];
		let size = 0;
		for (const reader = response.body?.getReader(); reader; ) {
			const { done, value } = await reader.read();
			if (done) break;
			size += value.length;
			if (size > MAX_ANSWER) {
				await reader.cancel();
				return ['', ''];
			}
			chunks.push(value);
		}
		const body = new Uint8Array(size);
		let at = 0;
		for (const chunk of chunks) {
			body.set(chunk, at);
			at += chunk.length;
		}
		return [String(response.status), body];
	} catch {
		return ['', ''];
	}
}

/** @param {WebAssembly.Module} module */
export async function createSealer(module, options = {}) {
	const { dnsServer = '', keyServer = '', fetch = globalThis.fetch } = options;
	const directory = await instantiate(module);
	directory('configure', dnsServer, keyServer);

	/** `{ key }`, or `{ status }` when there is none. */
	async function find(address) {
		for (;;) {
			const step = JSON.parse(decoder.decode(directory('next', address)));
			if (!step.url) return step;
			const response = await request(fetch, step.url, step.accept);
			directory('answer', String(step.id), ...response);
		}
	}

	return {
		async seal(message, recipient) {
			const bytes = typeof message === 'string' ? encoder.encode(message) : message;
			const { key, status } = await find(recipient);
			if (!key) return { message: bytes, status };
			// An instance of its own: the memory a large message takes is given back.
			const call = await instantiate(module);
			return { message: call('seal', key, bytes), status: 'sealed' };
		},
	};
}
