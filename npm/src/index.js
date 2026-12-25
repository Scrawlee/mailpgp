import wasm from '../dist/wasm.js';
import { createSealer as create } from './core.js';

export { MailpgpError } from './core.js';

let module;
let shared;

export function createSealer(options) {
	module ??= WebAssembly.compile(Uint8Array.from(atob(wasm), (c) => c.charCodeAt(0)));
	return module.then((compiled) => create(compiled, options));
}

export async function seal(message, recipient) {
	shared ??= createSealer();
	return (await shared).seal(message, recipient);
}
