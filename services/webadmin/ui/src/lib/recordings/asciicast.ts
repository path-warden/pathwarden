// Parsing and playback rendering for asciicast v2 session recordings
// (specs/session-recording §4; REQ-025, REQ-027).
//
// The server streams a header line followed by `[seconds, code, data]` event lines. We parse those
// and render the terminal state at a given playback time. ANSI SGR/color and full-screen cursor
// addressing are not emulated (a v1.x refinement): escape sequences are stripped, and `\r`/`\n` are
// honored so line-oriented shell output (including carriage-return progress updates) reads correctly.

export interface CastHeader {
	version: number;
	width: number;
	height: number;
	timestamp?: number;
	title?: string;
}

export interface CastEvent {
	time: number; // seconds from session start
	code: 'o' | 'r' | string;
	data: string;
}

export interface Cast {
	header: CastHeader;
	events: CastEvent[];
	/** Total duration in seconds (time of the last event, or 0). */
	duration: number;
}

/** Parse an asciicast v2 document. Blank lines are ignored; a missing/invalid header falls back to
 * an 80x24 default so a body-only stream still plays. */
export function parseCast(text: string): Cast {
	let header: CastHeader = { version: 2, width: 80, height: 24 };
	const events: CastEvent[] = [];
	for (const raw of text.split('\n')) {
		const line = raw.trim();
		if (!line) continue;
		let parsed: unknown;
		try {
			parsed = JSON.parse(line);
		} catch {
			continue;
		}
		if (Array.isArray(parsed) && parsed.length >= 3) {
			events.push({ time: Number(parsed[0]) || 0, code: String(parsed[1]), data: String(parsed[2]) });
		} else if (parsed && typeof parsed === 'object' && 'version' in parsed) {
			const h = parsed as Record<string, unknown>;
			header = {
				version: Number(h.version) || 2,
				width: Number(h.width) || 80,
				height: Number(h.height) || 24,
				timestamp: h.timestamp ? Number(h.timestamp) : undefined,
				title: h.title ? String(h.title) : undefined
			};
		}
	}
	const duration = events.length ? events[events.length - 1].time : 0;
	return { header, events, duration };
}

// Escape-anchored: CSI (ESC [ … final byte), OSC (ESC ] … BEL/ST), and other two-byte ESC sequences.
// eslint-disable-next-line no-control-regex
const ANSI = /\[[0-9;?]*[ -/]*[@-~]|\][^]*(?:|\\)|[@-Z\\-_]/g;

/** Strip ANSI escape sequences (CSI, OSC, and lone two-byte escapes). */
export function stripAnsi(s: string): string {
	return s.replace(ANSI, '');
}

/** Render the terminal text as of `uptoSeconds` by replaying output events, honoring `\n` (new line),
 * `\r` (return to column 0, overwriting), and backspace. Returns the visible text (trailing blank
 * lines trimmed). */
export function renderAt(cast: Cast, uptoSeconds: number): string {
	const lines: string[] = [''];
	let row = 0;
	let col = 0;
	for (const ev of cast.events) {
		if (ev.code !== 'o') continue;
		if (ev.time > uptoSeconds) break;
		for (const ch of stripAnsi(ev.data)) {
			if (ch === '\n') {
				row += 1;
				if (lines[row] === undefined) lines[row] = '';
				col = 0;
			} else if (ch === '\r') {
				col = 0;
			} else if (ch === '\b') {
				if (col > 0) col -= 1;
			} else {
				const line = (lines[row] ?? '').padEnd(col, ' ');
				lines[row] = line.slice(0, col) + ch + line.slice(col + 1);
				col += 1;
			}
		}
	}
	while (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
	return lines.join('\n');
}
