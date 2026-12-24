/**
 * The demo page: loads what the build recorded from scro (scripts/build-demo.ts),
 * starts the fake backends, and offers the frames their host API as
 * `window.scroDemo`: the gate app's and the vault page's requests, their
 * hand-offs to each other, and the vault page's passkey prompt.
 */
import { type Answer, type Beat, type CliLines, type GateFixture, GateBackend, VaultBackend, type VaultFixture } from './backend';
import { Desktop } from './desktop';
import { fakeKey, navigateGate, play } from './story';
import { Terminal } from './terminal';

// Not the page's own address: the homepage serves this page too.
const base = `${import.meta.env.BASE_URL.replace(/\/$/, '')}/demo`;
const pretendUi = 'https://scro.example.com';

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

const isGateFixture = (v: unknown): v is GateFixture => isRecord(v) && Array.isArray(v.runs) && isRecord(v.bodies) && isRecord(v.mainRun) && isRecord(v.commits) && isRecord(v.keyRequest);
const isVaultFixture = (v: unknown): v is VaultFixture => isRecord(v) && typeof v.requestId === 'string' && typeof v.credentialId === 'string' && isRecord(v.reads);
const isCliLines = (v: unknown): v is CliLines => isRecord(v) && typeof v.demoCredentialId === 'string' && isRecord(v.requestKey);

async function load<T>(name: string, guard: (v: unknown) => v is T): Promise<T> {
	const res = await fetch(`${base}/data/${name}.json`);
	const data: unknown = await res.json();
	if (!guard(data)) throw new Error(`demo: ${name}.json is not what the demo reads`);
	return data;
}

/** The proxy process's record of the request an approval's model names, as the vault page checks it. */
function recordOf(answer: Answer, records: Map<string, unknown>) {
	const data: unknown = JSON.parse(answer.body);
	if (!isRecord(data) || !isRecord(data.model) || !isRecord(data.model.signed)) return;
	const model = data.model;
	const signed = data.model.signed;
	const change: unknown = typeof signed.change === 'string' ? JSON.parse(signed.change) : null;
	if (!isRecord(change) || !isRecord(change.request) || !isRecord(change.credential) || typeof model.request_id !== 'string') return;
	const request = change.request;
	records.set(model.request_id, {
		request_id: model.request_id,
		gate: model.gate,
		agent_id: change.agentId,
		agent_addr: '100.64.0.7',
		credential_ids: [change.credential.id],
		method: request.method,
		url: request.sentUrl,
		headers: {},
		body_hmac: request.bodyHmac,
		body_truncated: request.bodyTruncated,
		signing: request.signing ?? null,
		arrived_at: new Date(Date.now() - 4000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
		held: true,
	});
}

/**
 * The vault page's `localStorage`, which ends with this page. The browser's own
 * outlives it: the vault page would compare a replayed story's state with the
 * last one's and warn of a rollback.
 */
function vaultStorage() {
	const items = new Map<string, string>();
	return {
		get length() {
			return items.size;
		},
		key: (n: number) => [...items.keys()][n] ?? null,
		getItem: (key: string) => items.get(key) ?? null,
		setItem: (key: string, value: string) => void items.set(key, value),
		removeItem: (key: string) => void items.delete(key),
		clear: () => items.clear(),
	};
}

async function start() {
	const mount = document.getElementById('demo');
	if (mount === null) return;
	const embedded = new URLSearchParams(window.location.search).get('embed') === '1';
	let expandedState = false;
	let mountedDesk: Desktop | null = null;

	const postClose = () => {
		window.parent.postMessage({ type: 'scro-demo-close' }, window.location.origin);
	};
	const onKey = (e: KeyboardEvent) => {
		if (e.key === 'Escape') postClose();
	};

	if (embedded) {
		document.documentElement.dataset.embed = '1';
		window.addEventListener('message', (e) => {
			if (e.origin !== window.location.origin) return;
			if (isRecord(e.data) && e.data.type === 'scro-demo-expanded') {
				expandedState = Boolean(e.data.expanded);
				mountedDesk?.setPreview(!expandedState);
			}
		});
		if (window.parent !== window) {
			window.addEventListener('keydown', onKey);
			window.parent.postMessage({ type: 'scro-demo-ready' }, window.location.origin);
		}
	}

	const [fixture, vaultFixture, cli] = await Promise.all([load('gate', isGateFixture), load('vault', isVaultFixture), load('cli', isCliLines)]);

	const term = new Terminal('~/acme/web');
	const desk = new Desktop(term.root, base);
	mountedDesk = desk;
	mount.replaceChildren(desk.root);

	if (embedded) {
		desk.setPreview(!expandedState);
		if (window.parent !== window) {
			window.parent.postMessage({ type: 'scro-demo-ready' }, window.location.origin);
			for (const frame of [desk.gateFrame, desk.vaultFrame]) {
				frame.addEventListener('load', () => {
					try {
						frame.contentWindow?.addEventListener('keydown', onKey);
					} catch {
						// Ignore if frame origin differs.
					}
				});
			}
		}
	}

	const waiting = new Map<Beat, (decision: string) => void>();
	let keyStored: ((id: string) => void) | null = null;
	const gate = new GateBackend(fixture, { decided: (beat, decision) => waiting.get(beat)?.(decision) }, [
		['https://vault.example/', `${window.location.origin}${base}/vault/`],
		['https://vault.example', window.location.origin],
		['http://localhost:3000', pretendUi],
		[fixture.keyRequest.id, vaultFixture.requestId],
	]);
	const records = new Map<string, unknown>();
	const vaultModule = `${base}/vault/assets/vault.js`;
	const vault = new VaultBackend(
		vaultFixture,
		gate,
		{ stored: (id) => keyStored?.(id) },
		[[pretendUi, window.location.origin]],
		(id) => records.get(id),
		async (action) => {
			// The vault page's own canonical form and challenge (docs/formats.md), as the proxy process computes them.
			const v: unknown = await import(/* @vite-ignore */ vaultModule);
			const nonce = crypto.getRandomValues(new Uint8Array(32));
			if (!isRecord(v) || typeof v.canonicalBytes !== 'function' || typeof v.challenge !== 'function' || typeof v.b64u !== 'function') throw new Error('demo: the vault page has no challenge');
			const digest: unknown = await v.challenge(v.canonicalBytes(action), nonce);
			return { nonce: String(v.b64u(nonce)), challenge: String(v.b64u(digest)) };
		},
	);

	/** A frame's way out: the gate app's hand-off to the vault page, or the vault page's way back. */
	const leave = (frame: Window, url: string) => {
		const to = new URL(url);
		if (frame === desk.gateFrame.contentWindow && to.pathname.startsWith(`${base}/vault/`)) {
			desk.vaultFrame.contentWindow?.location.replace(`${base}/vault/${to.hash}`);
			desk.show('vault', `vault.scro.example.com/${to.hash}`);
			return;
		}
		if (frame === desk.vaultFrame.contentWindow && to.origin === window.location.origin) {
			navigateGate(desk, to.pathname);
			desk.show('gate', `scro.example.com${to.pathname}`);
			window.setTimeout(() => desk.resetVault(), 600);
			return;
		}
		console.warn(`demo: a frame left for ${url}`);
	};

	// Without the Navigation API, a frame's way out loads in the frame; the host takes it from there.
	if (!('navigation' in window)) {
		for (const frame of [desk.gateFrame, desk.vaultFrame]) {
			frame.addEventListener('load', () => {
				const win = frame.contentWindow;
				if (win === null) return;
				const at = win.location;
				const home = frame === desk.gateFrame ? `${base}/app/` : `${base}/vault/`;
				if (at.pathname.startsWith(home)) return;
				const url = at.href;
				win.location.replace(home);
				leave(win, url);
			});
		}
	}

	Object.assign(window, {
		scroDemo: {
			gateFetch: async (method: string, path: string, body: string | null) => gate.gate(method, path, body),
			vaultFetch: async (method: string, path: string, body: string | null) => {
				const answer = await vault.vault(method, path, body);
				if (path === '/v1/relay/approval.begin' && answer.status === 200) recordOf(answer, records);
				return answer;
			},
			leave,
			vaultStorage: vaultStorage(),
			passkey: (_frame: Window) => desk.passkey('vault.scro.example.com'),
			// What the store-a-key screen types in by itself (demo/vault-shim.js).
			typing: { label: 'release notes', key: fakeKey },
		},
	});

	desk.load();

	await play({
		term,
		desk,
		gate,
		fixture,
		cli,
		requestId: vaultFixture.requestId,
		keyStored: () =>
			new Promise((resolve) => {
				keyStored = resolve;
			}),
		decided: (beat) =>
			new Promise((resolve) => {
				waiting.set(beat, resolve);
			}),
	});
}

void start();
