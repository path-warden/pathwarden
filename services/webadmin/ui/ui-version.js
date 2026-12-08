import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));

export function uiVersion() {
	const files = [
		'package.json',
		'package-lock.json',
		'svelte.config.js',
		'ui-version.js',
		'vite.config.ts',
		'tsconfig.json'
	];
	const collect = (directory) => {
		for (const entry of readdirSync(join(root, directory), { withFileTypes: true })) {
			const path = join(directory, entry.name);
			if (entry.isDirectory()) collect(path);
			else files.push(path);
		}
	};
	collect('src');
	collect('static');
	files.sort();

	const hash = createHash('sha256');
	for (const file of files) {
		hash.update(file.replaceAll('\\', '/'));
		hash.update('\0');
		hash.update(readFileSync(join(root, file)));
	}
	return `ui-${hash.digest('hex').slice(0, 16)}`;
}
