/**
 * The simulated desktop: a Mac with the terminal window and a browser
 * window for scro's pages, or the terminal beside an iPhone, or on a phone
 * the terminal full screen with scro sliding over it. scro's pages are the
 * real gate app and vault page in two iframes that load once and never move
 * in the DOM, so switching the device or the view never reloads them.
 *
 * Motion (values from the sources in demo/README.md): windows open and close
 * in 200 ms with opacity and scale from 0.95; notifications slide in over
 * 400 ms; sheets slide up over 500 ms on cubic-bezier(0.32, 0.72, 0, 1).
 */

export type Device = 'mac' | 'iphone';

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls: string, ...children: Array<Node | string>) => {
	const node = document.createElement(tag);
	if (cls) node.className = cls;
	node.append(...children);
	return node;
};

const icon = (svg: string) => {
	const span = el('span', 'icon');
	span.innerHTML = svg;
	return span;
};

const fingerprint =
	'<svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M14 20a10 10 0 0 1 20 0v4"/><path d="M10 26v-6a14 14 0 0 1 24.5-9.3"/><path d="M38 18.5c.6 1.7 1 3.6 1 5.5v2"/><path d="M19 21a5 5 0 0 1 10 0v6c0 4-1.4 7.6-3.7 10.4"/><path d="M24 22v5c0 6-3 11-7.5 14"/><path d="M14 26v1c0 3.5-1 6.7-2.7 9.3"/><path d="M34 29c-.4 4.2-1.8 8-4 11.2"/></svg>';
const faceId =
	'<svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M6 15V10a4 4 0 0 1 4-4h5M33 6h5a4 4 0 0 1 4 4v5M42 33v5a4 4 0 0 1-4 4h-5M15 42h-5a4 4 0 0 1-4-4v-5"/><path d="M17 18v3M31 18v3M24 18v8h-2M18 32c3.5 3 8.5 3 12 0"/></svg>';
const check = '<svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 25l7 7 15-16"/></svg>';

export interface Notice {
	readonly title: string;
	readonly body: string;
}

const sleep = (ms: number) => new Promise<void>((r) => window.setTimeout(r, ms));
const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
/** Waits for a CSS transition of `ms` to finish; at once under reduced motion. */
const settle = (ms: number) => sleep(reducedMotion() ? 0 : ms);

export class Desktop {
	readonly root: HTMLElement;
	readonly gateFrame: HTMLIFrameElement;
	readonly vaultFrame: HTMLIFrameElement;
	private readonly desk: HTMLElement;
	private readonly device: HTMLElement;
	private readonly address: HTMLElement;
	private readonly notices: HTMLElement;
	private readonly phoneNotices: HTMLElement;
	private readonly keyNote: HTMLElement;
	private readonly caption: HTMLElement;
	private readonly toggle: HTMLElement;
	private readonly clock: HTMLElement;
	private readonly sheet: HTMLElement;
	private showing: 'gate' | 'vault' | null = null;
	private switchRaf = 0;

	constructor(terminal: HTMLElement, private readonly base: string) {
		this.gateFrame = el('iframe', 'frame frame-gate');
		this.gateFrame.title = 'scro';
		this.vaultFrame = el('iframe', 'frame frame-vault');
		this.vaultFrame.title = 'scro vault page';
		for (const f of [this.gateFrame, this.vaultFrame]) f.setAttribute('tabindex', '-1');

		this.address = el('span', 'addr-text', 'scro.example.com');
		const lights = el('span', 'lights', el('i', ''), el('i', ''), el('i', ''));
		const browserBar = el('div', 'browser-bar', lights, el('div', 'addr', icon('<svg viewBox="0 0 16 16" aria-hidden="true"><path fill="currentColor" d="M5 7V5a3 3 0 0 1 6 0v2h.5A1.5 1.5 0 0 1 13 8.5v5a1.5 1.5 0 0 1-1.5 1.5h-7A1.5 1.5 0 0 1 3 13.5v-5A1.5 1.5 0 0 1 4.5 7H5zm1.5 0h3V5a1.5 1.5 0 0 0-3 0v2z"/></svg>'), this.address));
		this.clock = el('span', 'status-time', '9:41');
		const statusBar = el('div', 'status-bar', this.clock, el('span', 'island'), el('span', 'status-icons', '▴▴▴ ◖▮'));
		this.phoneNotices = el('div', 'phone-notices');
		const home = el('div', 'phone-home', el('div', 'home-time', ''), el('div', 'home-date', ''));
		this.sheet = el('div', 'passkey');
		this.sheet.hidden = true;
		const screen = el('div', 'device-screen', this.gateFrame, this.vaultFrame, home, this.phoneNotices, this.sheet);
		const close = el('button', 'device-close', '×');
		close.setAttribute('aria-label', 'Close');
		close.addEventListener('click', () => this.onClose?.());
		this.device = el('section', 'device', statusBar, browserBar, screen, close);
		this.device.setAttribute('aria-label', 'scro');

		this.notices = el('div', 'notices');
		this.notices.setAttribute('aria-live', 'polite');
		this.keyNote = el('aside', 'keynote');
		this.keyNote.hidden = true;
		this.caption = el('p', 'caption');
		this.caption.setAttribute('aria-live', 'polite');

		const termWin = el('section', 'win term-win', el('div', 'win-bar', el('span', 'lights', el('i', ''), el('i', ''), el('i', '')), el('span', 'win-title', 'acme/web — zsh')), terminal);
		termWin.setAttribute('aria-label', 'Terminal');
		this.desk = el('div', 'desk', termWin, this.keyNote, this.device, this.notices);

		this.toggle = el('div', 'toggle');
		this.toggle.setAttribute('role', 'radiogroup');
		this.toggle.setAttribute('aria-label', 'Show scro on');
		for (const [value, label] of [['mac', 'Mac'], ['iphone', 'iPhone']] as const) {
			const b = el('button', 'toggle-option', label);
			b.setAttribute('type', 'button');
			b.setAttribute('role', 'radio');
			b.dataset.device = value;
			b.addEventListener('click', () => this.setDevice(value));
			this.toggle.append(b);
		}
		const embedded = new URLSearchParams(window.location.search).get('embed') === '1';
		const menuItems: Array<Node | string> = [];
		if (!embedded) {
			const back = el('a', 'menu-back', '← scro.dev');
			back.setAttribute('href', '/');
			back.setAttribute('target', '_top');
			menuItems.push(back);
		}
		menuItems.push(el('span', 'menu-app', 'Terminal'), el('span', 'menu-item', 'Shell'), el('span', 'menu-item', 'Edit'), el('span', 'menu-item', 'View'), this.toggle, el('span', 'menu-clock', ''));
		if (!embedded) {
			const cta = el('a', 'menu-cta', 'Deploy scro!');
			cta.setAttribute('href', '/deploy/');
			cta.setAttribute('target', '_top');
			menuItems.push(cta);
		}
		const menu = el('header', 'menubar', ...menuItems);
		this.root = el('div', 'demo', menu, this.desk, this.caption);
		this.root.dataset.view = 'terminal';
		if (embedded) this.root.dataset.preview = 'true';
		// On a phone the phone is the device: the terminal full screen, scro sliding over it.
		const narrow = window.matchMedia('(max-width: 760px)');
		const fit = () => {
			this.root.classList.toggle('narrow', narrow.matches);
			if (narrow.matches) this.setDevice('iphone');
			else this.syncNotices();
		};
		narrow.addEventListener('change', fit);
		this.setDevice(embedded ? 'iphone' : 'mac');
		fit();
		this.tickClock();
		window.setInterval(() => this.tickClock(), 15_000);
	}

	/** Loads scro's pages, once the host API they call is in place. */
	load() {
		this.gateFrame.src = `${this.base}/app/`;
		this.vaultFrame.src = `${this.base}/vault/`;
	}

	/** Loads the vault page afresh while it is out of sight, so the next hand-off finds no dialog of the last one. */
	resetVault() {
		this.vaultFrame.contentWindow?.location.replace(`${this.base}/vault/`);
	}

	/** Called when the person closes scro's window by hand. */
	onClose: (() => void) | null = null;

	private tickClock() {
		const now = new Date();
		const time = now.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
		this.clock.textContent = time.replace(/\s?[AP]M$/i, '');
		const menuClock = this.root?.querySelector('.menu-clock');
		if (menuClock) menuClock.textContent = `${now.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' })}  ${time}`;
		const homeTime = this.device.querySelector('.home-time');
		const homeDate = this.device.querySelector('.home-date');
		if (homeTime) homeTime.textContent = time.replace(/\s?[AP]M$/i, '');
		if (homeDate) homeDate.textContent = now.toLocaleDateString([], { weekday: 'long', day: 'numeric', month: 'long' });
	}

	private noticeHost(): HTMLElement {
		return this.deviceNow === 'iphone' && !this.root.classList.contains('narrow') ? this.phoneNotices : this.notices;
	}

	private syncNotices() {
		const target = this.noticeHost();
		const other = target === this.phoneNotices ? this.notices : this.phoneNotices;
		while (other.firstChild) target.append(other.firstChild);
	}

	setDevice(device: Device) {
		const changed = this.root.dataset.device !== undefined && this.root.dataset.device !== device;
		if (changed) {
			this.root.dataset.switching = 'true';
			window.cancelAnimationFrame(this.switchRaf);
		}
		this.root.dataset.device = device;
		for (const b of this.toggle.querySelectorAll<HTMLElement>('.toggle-option')) b.setAttribute('aria-checked', String(b.dataset.device === device));
		this.syncNotices();
		if (changed) {
			// Commit the target device geometry with transitions disabled before re-enabling them.
			void this.root.offsetWidth;
			this.switchRaf = window.requestAnimationFrame(() => {
				this.switchRaf = 0;
				delete this.root.dataset.switching;
			});
		}
	}

	get deviceNow(): Device {
		return this.root.dataset.device === 'iphone' ? 'iphone' : 'mac';
	}

	setPreview(preview: boolean) {
		if (preview) this.root.dataset.preview = 'true';
		else delete this.root.dataset.preview;
	}

	/** A line under the desktop that says what to do next, or nothing. */
	say(text: string) {
		this.caption.textContent = text;
	}

	/** A scro notification; resolves when the person clicks it. */
	notify(notice: Notice): Promise<void> {
		const host = this.noticeHost();
		const img = el('img', 'notice-icon');
		img.src = `${this.base}/scro-icon.svg`;
		img.alt = '';
		const b = el('button', 'notice', img, el('span', 'notice-text', el('span', 'notice-head', el('span', 'notice-app', 'scro'), el('span', 'notice-time', 'now')), el('span', 'notice-title', notice.title), el('span', 'notice-body', notice.body)));
		b.setAttribute('type', 'button');
		host.append(b);
		requestAnimationFrame(() => requestAnimationFrame(() => b.classList.add('in')));
		return new Promise((resolve) => {
			b.addEventListener('click', () => {
				b.classList.remove('in');
				b.classList.add('out');
				window.setTimeout(() => b.remove(), 200);
				resolve();
			});
		});
	}

	/** The fake key the person copies; resolves once copied. */
	offerKey(key: string): Promise<void> {
		const value = el('code', 'keynote-key', key);
		const copy = el('button', 'keynote-copy', 'Copy');
		copy.setAttribute('type', 'button');
		this.keyNote.replaceChildren(
			el('p', 'keynote-head', 'Your new OpenAI key'),
			el('p', 'keynote-fake', 'Fake, for this demo. It works nowhere.'),
			value,
			copy,
		);
		this.keyNote.hidden = false;
		requestAnimationFrame(() => requestAnimationFrame(() => this.keyNote.classList.add('in')));
		return new Promise((resolve) => {
			copy.addEventListener('click', () => {
				void navigator.clipboard?.writeText(key).catch(() => undefined);
				copy.textContent = 'Copied';
				copy.classList.add('done');
				resolve();
			});
		});
	}

	hideKey() {
		this.keyNote.classList.remove('in');
		window.setTimeout(() => {
			this.keyNote.hidden = true;
		}, 200);
	}

	/** Opens scro's window on the gate app or the vault page. */
	async open(on: 'gate' | 'vault', address: string) {
		this.show(on, address);
		this.root.dataset.view = 'app';
		this.device.classList.add('open');
		await settle(220);
	}

	/** Shows the gate app or the vault page in the open window: in the iPhone, the vault page as a sheet over the app. */
	show(on: 'gate' | 'vault', address: string) {
		this.showing = on;
		this.device.dataset.showing = on;
		this.address.textContent = address;
		(on === 'gate' ? this.gateFrame : this.vaultFrame).focus({ preventScroll: true });
	}

	get shown(): 'gate' | 'vault' | null {
		return this.showing;
	}

	async close() {
		this.device.classList.remove('open');
		this.root.dataset.view = 'terminal';
		await settle(220);
		this.showing = null;
		this.device.dataset.showing = '';
	}

	/**
	 * The passkey prompt: Touch ID on the Mac, which waits for a click on the
	 * sensor, or Face ID on the iPhone, which looks once. Resolves on the tap,
	 * rejects with NotAllowedError on Cancel.
	 */
	passkey(rpId: string): Promise<void> {
		const mac = this.deviceNow === 'mac';
		const glyph = el('button', 'passkey-glyph', icon(mac ? fingerprint : faceId));
		glyph.setAttribute('type', 'button');
		glyph.setAttribute('aria-label', mac ? 'Touch the sensor' : 'Look at the phone');
		const cancel = el('button', 'passkey-cancel', 'Cancel');
		cancel.setAttribute('type', 'button');
		const card = el('div', 'passkey-card', glyph, el('p', 'passkey-title', mac ? 'Touch ID' : 'Face ID'), el('p', 'passkey-for', `Sign in with your passkey for “${rpId}”`), mac ? el('p', 'passkey-hint', 'Touch the sensor') : el('span', ''), cancel);
		this.sheet.replaceChildren(card);
		this.sheet.dataset.kind = mac ? 'touch' : 'face';
		this.sheet.hidden = false;
		requestAnimationFrame(() => requestAnimationFrame(() => this.sheet.classList.add('in')));
		const done = async () => {
			glyph.replaceChildren(icon(check));
			card.classList.add('ok');
			await sleep(reducedMotion() ? 0 : 380);
			this.sheet.classList.remove('in');
			await settle(200);
			this.sheet.hidden = true;
		};
		return new Promise((resolve, reject) => {
			cancel.addEventListener('click', () => {
				this.sheet.classList.remove('in');
				this.sheet.hidden = true;
				reject(new DOMException('The passkey prompt was cancelled.', 'NotAllowedError'));
			});
			const tap = () => void done().then(resolve);
			if (mac) glyph.addEventListener('click', tap);
			else {
				glyph.classList.add('scanning');
				window.setTimeout(tap, reducedMotion() ? 0 : 900);
			}
		});
	}

	/** The end card over the desktop. */
	end(card: HTMLElement) {
		const overlay = el('div', 'endcard', card);
		this.root.append(overlay);
		requestAnimationFrame(() => requestAnimationFrame(() => overlay.classList.add('in')));
	}
}
