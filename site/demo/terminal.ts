/**
 * The terminal of the demo: an AI coding agent's TUI in the look everybody
 * knows from Claude Code: the prompt box, ⏺ bullets for text and tool calls,
 * ⎿ results indented under them, the spinner. No logo and no product name.
 */

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls: string, ...children: Array<Node | string>) => {
	const node = document.createElement(tag);
	if (cls) node.className = cls;
	node.append(...children);
	return node;
};

const spinnerGlyphs = ['·', '✢', '✳', '✶', '✻', '✽', '✻', '✶', '✳', '✢'];

export interface ToolCall {
	/** Lines under the call, after ⎿. */
	result(lines: ReadonlyArray<string>, tone?: 'ok' | 'error'): void;
	/** Adds lines to the result. */
	more(lines: ReadonlyArray<string>, tone?: 'ok' | 'error'): void;
	/** The call's bullet: running, done or failed. */
	state(state: 'running' | 'ok' | 'error'): void;
	readonly node: HTMLElement;
}

export interface DiffLine {
	readonly n: number;
	readonly kind: ' ' | '+' | '-';
	readonly text: string;
}

export class Terminal {
	readonly root: HTMLElement;
	private readonly log: HTMLElement;
	private readonly spinner: HTMLElement;
	private readonly spinnerGlyph: HTMLElement;
	private readonly spinnerText: HTMLElement;
	private readonly input: HTMLElement;
	private readonly box: HTMLElement;
	private readonly hint: HTMLElement;
	private spinning = 0;
	private started = 0;
	private onSend: (() => void) | null = null;

	constructor(title: string) {
		this.log = el('div', 'tui-log');
		this.log.setAttribute('role', 'log');
		this.log.setAttribute('aria-live', 'polite');
		this.spinnerGlyph = el('span', 'tui-spin-glyph', '✻');
		this.spinnerText = el('span', 'tui-spin-text');
		this.spinner = el('div', 'tui-spinner', this.spinnerGlyph, ' ', this.spinnerText);
		this.spinner.hidden = true;
		this.input = el('span', 'tui-input');
		this.box = el('button', 'tui-box', el('span', 'tui-caret', '>'), ' ', this.input);
		this.box.setAttribute('type', 'button');
		this.box.addEventListener('click', () => this.onSend?.());
		this.hint = el('div', 'tui-hint', '? for shortcuts');
		const head = el('div', 'tui-cwd', title);
		this.root = el('div', 'tui', head, this.log, this.spinner, this.box, this.hint);
	}

	private add(node: HTMLElement) {
		this.log.append(node);
		this.scroll();
		return node;
	}

	scroll() {
		this.log.scrollTop = this.log.scrollHeight;
	}

	/** The person's prompt, as the transcript shows it after sending. */
	user(text: string) {
		this.add(el('div', 'tui-user', el('span', 'tui-user-mark', '> '), text));
	}

	/** The agent's text: a white bullet and the text, hanging under it. */
	say(text: string) {
		this.add(el('div', 'tui-msg', el('span', 'tui-dot', '⏺'), el('span', 'tui-msg-text', ...inline(text))));
	}

	/** A tool call: `Name(args)`, its result added later. */
	tool(name: string, args: string): ToolCall {
		const dot = el('span', 'tui-dot tui-dot-running', '⏺');
		const out = el('div', 'tui-out');
		const node = this.add(el('div', 'tui-tool', el('div', 'tui-call', dot, el('span', 'tui-call-text', el('b', '', name), `(${args})`)), out));
		const lines = (texts: ReadonlyArray<string>, tone?: 'ok' | 'error') =>
			texts.map((t, i) => el('div', `tui-line${tone === 'error' ? ' tui-line-error' : ''}`, el('span', 'tui-elbow', out.childElementCount === 0 && i === 0 ? '⎿ ' : '  '), t));
		const call: ToolCall = {
			node,
			result: (texts, tone) => {
				out.replaceChildren();
				out.append(...lines(texts, tone));
				this.scroll();
			},
			more: (texts, tone) => {
				out.append(...lines(texts, tone));
				this.scroll();
			},
			state: (state) => {
				dot.className = `tui-dot tui-dot-${state}`;
			},
		};
		return call;
	}

	/** An edit's result: the summary line, then the changed lines with their numbers. */
	diff(call: ToolCall, summary: string, lines: ReadonlyArray<DiffLine>) {
		call.result([summary]);
		const rows = lines.map((l) =>
			el('div', `tui-diff tui-diff-${l.kind === '+' ? 'add' : l.kind === '-' ? 'del' : 'ctx'}`, el('span', 'tui-diff-n', String(l.n).padStart(3, ' ')), ` ${l.kind} `, l.text),
		);
		call.node.querySelector('.tui-out')?.append(el('div', 'tui-diff-box', ...rows));
		call.state('ok');
		this.scroll();
	}

	/** The spinner with its verb and the seconds since it started, or none. */
	spin(verb: string | null) {
		window.clearInterval(this.spinning);
		this.spinner.hidden = verb === null;
		if (verb === null) return;
		this.started = performance.now();
		let i = 0;
		const tick = () => {
			const s = Math.floor((performance.now() - this.started) / 1000);
			this.spinnerGlyph.textContent = spinnerGlyphs[i++ % spinnerGlyphs.length] ?? '✻';
			this.spinnerText.textContent = `${verb}… (${s}s · esc to interrupt)`;
		};
		tick();
		this.spinning = window.setInterval(tick, 120);
		this.scroll();
	}

	/**
	 * Offers the next prompt: shown in the box as the person would type it,
	 * sent with a click on the box or on a chip. Resolves once sent.
	 */
	offer(prompt: string): Promise<void> {
		this.input.textContent = prompt;
		this.input.classList.add('tui-input-offer');
		this.box.classList.add('tui-box-ready');
		this.box.setAttribute('aria-label', `Send: ${prompt}`);
		this.hint.textContent = '↵ click to send';
		return new Promise((resolve) => {
			this.onSend = () => {
				this.onSend = null;
				this.box.classList.remove('tui-box-ready');
				this.input.classList.remove('tui-input-offer');
				this.input.textContent = '';
				this.box.removeAttribute('aria-label');
				this.hint.textContent = '? for shortcuts';
				this.user(prompt);
				resolve();
			};
		});
	}

	/** A dim line in the transcript, such as the end of a session. */
	note(text: string) {
		this.add(el('div', 'tui-note', text));
	}
}

/** `code` spans in agent text, as the TUI shows them. */
const inline = (text: string): Array<Node | string> =>
	text.split(/(`[^`]+`)/).map((part) => (part.startsWith('`') && part.endsWith('`') ? el('code', 'tui-code', part.slice(1, -1)) : part));
