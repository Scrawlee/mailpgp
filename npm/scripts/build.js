// Compiles the Rust crate to WebAssembly, as a file and as a module that holds it.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../..', import.meta.url));
const dist = fileURLToPath(new URL('../dist/', import.meta.url));
const target = process.env.CARGO_TARGET_DIR ?? `${root}/target`;
// Panic messages hold the paths of the sources: not those of this machine.
const cargoHome = process.env.CARGO_HOME ?? `${homedir()}/.cargo`;
const flags = [`--remap-path-prefix=${cargoHome}=/cargo`, `--remap-path-prefix=${root}=/`];
execFileSync(
	'cargo',
	['build', '--profile', 'wasm', '--target', 'wasm32-wasip1', '-p', 'mailpgp-wasm'],
	{
		cwd: root,
		stdio: 'inherit',
		env: { ...process.env, CARGO_ENCODED_RUSTFLAGS: flags.join('\x1f') },
	},
);
mkdirSync(dist, { recursive: true });
const wasm = readFileSync(`${target}/wasm32-wasip1/wasm/mailpgp_wasm.wasm`);
writeFileSync(`${dist}/mailpgp.wasm`, wasm);
// The Go module embeds the same file; it is in the repository, as `go get` builds nothing.
writeFileSync(`${root}/go/mailpgp.wasm`, wasm);
writeFileSync(`${dist}/wasm.js`, `export default '${wasm.toString('base64')}';\n`);
for (const file of ['README.md', 'LICENSE']) copyFileSync(`${root}/${file}`, `${dist}/../${file}`);
console.log(`mailpgp.wasm: ${Math.round(wasm.length / 1024)} KB`);
