import { describe, it, expect } from 'vitest';
import { parseCast, stripAnsi, renderAt } from './asciicast';

const ESC = String.fromCharCode(27);

describe('parseCast', () => {
	it('parses header and events', () => {
		const text =
			'{"version":2,"width":100,"height":30,"timestamp":1751856000,"title":"t"}\n' +
			'[0.5,"o","hello"]\n' +
			'[1.25,"r","120x40"]\n';
		const cast = parseCast(text);
		expect(cast.header.width).toBe(100);
		expect(cast.header.height).toBe(30);
		expect(cast.events).toHaveLength(2);
		expect(cast.events[0]).toEqual({ time: 0.5, code: 'o', data: 'hello' });
		expect(cast.duration).toBe(1.25);
	});

	it('ignores blank and malformed lines and defaults a missing header', () => {
		const cast = parseCast('\n[0,"o","x"]\nnot json\n');
		expect(cast.header.width).toBe(80);
		expect(cast.events).toHaveLength(1);
	});
});

describe('stripAnsi', () => {
	it('removes color/SGR and cursor sequences but keeps text', () => {
		const colored = `${ESC}[31mred${ESC}[0m and ${ESC}[2Jcleared`;
		expect(stripAnsi(colored)).toBe('red and cleared');
	});

	it('leaves plain text (including brackets) untouched', () => {
		expect(stripAnsi('array[0] = 1')).toBe('array[0] = 1');
	});
});

describe('renderAt', () => {
	it('honors newlines and only replays events up to the given time', () => {
		const cast = parseCast('[0,"o","line one\\n"]\n[1,"o","line two"]\n[5,"o","\\nlate"]\n');
		expect(renderAt(cast, 2)).toBe('line one\nline two');
		expect(renderAt(cast, 10)).toBe('line one\nline two\nlate');
	});

	it('carriage return overwrites the current line (progress-bar style)', () => {
		const cast = parseCast('[0,"o","progress 10%\\rprogress 99%"]\n');
		expect(renderAt(cast, 1)).toBe('progress 99%');
	});

	it('strips ANSI in output while rendering', () => {
		// Real recordings escape ESC as  in the JSON line (as serde_json emits).
		const cast = parseCast('[0,"o","\\u001b[32mok\\u001b[0m"]\n');
		expect(renderAt(cast, 1)).toBe('ok');
	});
});
