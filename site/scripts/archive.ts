// tarGz packs files into a gzipped ustar archive, the format every tar reads.
// Written here rather than through the system tar, which on macOS adds
// AppleDouble entries for extended attributes.

import { gzipSync } from 'node:zlib';

export interface ArchiveEntry {
	// path inside the archive; a directory ends in "/"
	path: string;
	data?: Uint8Array;
	mtime: number;
}

const block = 512;

function octal(value: number, width: number): string {
	return value.toString(8).padStart(width - 1, '0') + '\0';
}

function header(entry: ArchiveEntry): Uint8Array {
	const name = new TextEncoder().encode(entry.path);
	if (name.length > 100) throw new Error(`${entry.path}: a ustar name holds at most 100 bytes`);
	const dir = entry.path.endsWith('/');
	const out = new Uint8Array(block);
	const put = (offset: number, text: string) => out.set(new TextEncoder().encode(text), offset);
	out.set(name, 0);
	put(100, octal(dir ? 0o755 : 0o644, 8));
	put(108, octal(0, 8));
	put(116, octal(0, 8));
	put(124, octal(entry.data?.length ?? 0, 12));
	put(136, octal(Math.floor(entry.mtime), 12));
	put(148, '        ');
	put(156, dir ? '5' : '0');
	put(257, 'ustar\0');
	put(263, '00');
	const sum = out.reduce((total, byte) => total + byte, 0);
	put(148, sum.toString(8).padStart(6, '0') + '\0 ');
	return out;
}

export function tarGz(entries: ArchiveEntry[]): Uint8Array {
	const parts: Uint8Array[] = [];
	for (const entry of entries) {
		parts.push(header(entry));
		if (entry.data) {
			parts.push(entry.data);
			const pad = (block - (entry.data.length % block)) % block;
			if (pad > 0) parts.push(new Uint8Array(pad));
		}
	}
	parts.push(new Uint8Array(block * 2));
	const tar = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
	let at = 0;
	for (const part of parts) {
		tar.set(part, at);
		at += part.length;
	}
	return gzipSync(tar);
}
