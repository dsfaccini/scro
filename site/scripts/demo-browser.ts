/**
 * Runs the demo's whole story in headless Chrome against the built site
 * (dist/), as a viewer would: on a Mac, on the iPhone beside the terminal,
 * on a phone, twice with a deny: of the first approval, opened at
 * /docs/demo/, and of the second, and once started over with a reload, as
 * Play again does. The other runs open the homepage. The
 * store-a-key screen types itself in; on the phone a press skips ahead. It
 * fails on any console error or warning, which includes every request the
 * fake backend has no answer for, and on an approval or Deny screen that
 * leaves its pattern, and checks the terminal's lines and the end card.
 *
 *   bun run build && bun scripts/demo-browser.ts [out dir]
 *
 * With an out dir it writes a screenshot of each beat there and a recording
 * of the Mac run. It launches the installed Google Chrome, or the browser at
 * SCRO_DEMO_CHROME.
 */
import { existsSync, mkdirSync, readdirSync, renameSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { type BrowserContext, chromium, type FrameLocator, type Locator, type Page } from 'playwright-core';
import { checkDecisionScreen } from '../../scripts/browser-a11y-checks.mjs';

const dist = resolve(import.meta.dir, '../dist');
const out = process.argv[2] === undefined ? null : resolve(process.argv[2]);
if (!existsSync(join(dist, 'docs/demo/index.html'))) throw new Error('build the site first: bun run build');
if (out !== null) mkdirSync(out, { recursive: true });

const server = Bun.serve({
	port: 0,
	hostname: '127.0.0.1',
	fetch(request) {
		const path = decodeURIComponent(new URL(request.url).pathname);
		let file = join(dist, path);
		if (!file.startsWith(dist)) return new Response('no', { status: 403 });
		if (existsSync(file) && statSync(file).isDirectory()) file = join(file, 'index.html');
		return existsSync(file) ? new Response(Bun.file(file)) : new Response(Bun.file(join(dist, 'docs/404.html')), { status: 404 });
	},
});
const origin = `http://127.0.0.1:${server.port}`;
const fakeKey = 'sk-proj-DEMO-0000-not-a-real-key-0000';

const browser = await chromium.launch(process.env.SCRO_DEMO_CHROME ? { executablePath: process.env.SCRO_DEMO_CHROME } : { channel: 'chrome' });

interface Run {
	readonly name: string;
	readonly page: Page;
	readonly context: BrowserContext;
	readonly problems: Array<string>;
	shot(label: string): Promise<void>;
}

async function open(name: string, options: { viewport: { width: number; height: number }; path?: string; mobile?: boolean; device?: 'iphone'; video?: boolean }): Promise<Run> {
	const context = await browser.newContext({
		viewport: options.viewport,
		...(options.mobile ? { isMobile: true, hasTouch: true, deviceScaleFactor: 3 } : {}),
		...(options.video && out !== null ? { recordVideo: { dir: join(out, 'video'), size: options.viewport } } : {}),
	});
	await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin });
	const page = await context.newPage();
	const problems: Array<string> = [];
	page.on('console', (m) => {
		if (m.type() === 'error' || m.type() === 'warning') problems.push(`${m.type()}: ${m.text()}`);
	});
	page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
	page.on('response', (r) => {
		if (r.status() >= 400) problems.push(`${r.status()} ${r.url()}`);
	});
	await page.goto(`${origin}${options.path ?? '/'}`, { waitUntil: 'load' });
	if (options.device === 'iphone') await page.getByRole('radio', { name: 'iPhone' }).click();
	let n = 0;
	return {
		name,
		page,
		context,
		problems,
		shot: async (label) => {
			if (out === null) return;
			await page.waitForTimeout(250);
			await page.screenshot({ path: join(out, `${name}-${String(++n).padStart(2, '0')}-${label}.png`) });
		},
	};
}

const gate = (r: Run): FrameLocator => r.page.frameLocator('.frame-gate');
const vault = (r: Run): FrameLocator => r.page.frameLocator('.frame-vault');
const mac = (r: Run) => r.page.locator('.demo[data-device="mac"]').count().then((c) => c > 0);

async function send(r: Run) {
	await r.page.locator('.tui-box-ready').click({ timeout: 20_000 });
}

async function clickNotice(r: Run) {
	await r.page.locator('.notice.in').click({ timeout: 20_000 });
}

/**
 * Waits until the desktop's windows, sheets and banners stop moving. A click
 * inside a frame aims at where the frame is when the click starts; while the
 * frame still slides in, the click lands beside its target. The desktop starts
 * a slide two frames after it shows a window, so the wait lets three pass first.
 */
async function settled(r: Run) {
	await r.page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => requestAnimationFrame(done)))));
	await r.page.waitForFunction(() =>
		document.getAnimations().every((a) => a.playState !== 'running' || !Number.isFinite(a.effect?.getComputedTiming().endTime ?? 0)),
	);
}

/** A click on a control in scro's window, once the window stands still. */
async function press(r: Run, control: Locator) {
	await settled(r);
	await control.click({ timeout: 10_000 });
}

/** A tap on a vault page button that asks for a passkey, then the prompt: the Touch ID sensor on the Mac; Face ID looks by itself. */
async function tapPasskey(r: Run, button: Locator, label: string) {
	await press(r, button);
	await r.page.locator('.passkey.in').waitFor({ timeout: 5000 });
	await r.shot(label);
	if (await mac(r)) await r.page.locator('.passkey-glyph').click();
	await r.page.locator('.passkey').waitFor({ state: 'hidden', timeout: 10_000 });
}

/** Waits until scro's window is closed and the terminal shows again. */
async function backToTerminal(r: Run) {
	await r.page.locator('.demo[data-view="terminal"]').waitFor({ timeout: 20_000 });
}

/**
 * The key: Copy, the notification, then the store-a-key screen types the label
 * and the key in by itself. With skip, a press on the page finishes the typing.
 */
async function storeKey(r: Run, skip = false) {
	await send(r);
	await r.page.locator('.keynote-copy').click({ timeout: 20_000 });
	await r.shot('key-copied');
	await clickNotice(r);
	const paste = vault(r).locator('#key-paste');
	await paste.waitFor({ timeout: 10_000 });
	if (await vault(r).locator('#state-warning').isVisible()) throw new Error(`${r.name}: the vault page warns of a state rollback`);
	if (skip) await press(r, vault(r).locator('#key-dialog-title'));
	await r.page.waitForFunction(
		(key) => document.querySelector<HTMLIFrameElement>('.frame-vault')?.contentDocument?.querySelector<HTMLInputElement>('#key-paste')?.value === key,
		fakeKey,
		{ timeout: skip ? 1000 : 5000 },
	);
	if ((await vault(r).locator('#key-request-label').inputValue()) !== 'release notes') throw new Error(`${r.name}: the label was not typed in`);
	await r.shot('key-typed');
	await press(r, vault(r).locator('#key-paste-use'));
	await tapPasskey(r, vault(r).locator('#key-store'), 'key-passkey');
	await vault(r).locator('#key-done').waitFor({ timeout: 10_000 });
	await r.shot('key-stored');
	await backToTerminal(r);
}

/** Fails when the approval or Deny screen in the demo's window leaves its pattern, as the gate's own browser tests do. */
async function patternHolds(r: Run, label: string) {
	const frame = await (await r.page.locator('.frame-gate').elementHandle())?.contentFrame();
	if (!frame) throw new Error(`${r.name}: no gate window on the ${label} approval`);
	const wrong = await checkDecisionScreen({ mouse: r.page.mouse, evaluate: frame.evaluate.bind(frame) });
	if (wrong.length) throw new Error(`${r.name}, ${label}: ${wrong.join('\n')}`);
}

/** An approval: the notification, the approval page, the option, then the vault page's tap, or Deny. */
async function decide(r: Run, label: string, how: { readonly grant?: string; readonly deny?: boolean } = {}) {
	await clickNotice(r);
	const page = gate(r);
	await page.getByRole('button', { name: /^Review|^Deny$/ }).first().waitFor({ timeout: 10_000 });
	await settled(r);
	if ((await page.getByRole('option', { name: /^from now on \(changes/ }).count()) > 0)
		throw new Error(`${r.name}: the ${label} approval offers a policy change, which the demo does not record`);
	if (how.grant !== undefined) {
		const time = page.getByRole('combobox', { name: 'How long' });
		const choice = await time.locator('option').filter({ hasText: `for ${how.grant},` }).first().getAttribute('value');
		await time.selectOption(choice);
	}
	await patternHolds(r, label);
	await r.shot(`${label}-approval`);
	if (how.deny) {
		await page.getByRole('button', { name: 'Deny', exact: true }).click();
		await patternHolds(r, `${label} deny`);
		await page.locator('.ask-no').getByRole('button', { name: 'Deny', exact: true }).click();
		await r.shot(`${label}-denied`);
		await backToTerminal(r);
		return;
	}
	await press(r, page.getByRole('button', { name: /^Review/ }));
	await tapPasskey(r, vault(r).locator('#ceremony-approve'), `${label}-passkey`);
	await vault(r).locator('#ceremony-done').waitFor({ timeout: 10_000 });
	await r.shot(`${label}-approved`);
	await backToTerminal(r);
}

/** Waits until the terminal shows every text, for up to 5 s. */
const expectText = async (r: Run, texts: ReadonlyArray<string>) => {
	let missing: ReadonlyArray<string> = texts;
	for (let i = 0; i < 50 && missing.length; i++) {
		const log = await r.page.locator('.tui-log').innerText();
		missing = texts.filter((t) => !log.includes(t));
		if (missing.length) await r.page.waitForTimeout(100);
	}
	if (missing.length) throw new Error(`${r.name}: the terminal lacks ${JSON.stringify(missing)}`);
};

async function wholeStory(r: Run, skipTyping = false) {
	await r.shot('start');
	await storeKey(r, skipTyping);
	await expectText(r, ['Asked the person for an OpenAI key. Waiting up to 100 s.', 'The env file now sets OPENAI_API_KEY.', 'Run commands that need it as scro run -- <command>.']);
	await send(r);
	await decide(r, 'secret');
	await decide(r, 'push', { grant: '1 h' });
	await r.page.locator('.tui-box-ready').waitFor({ timeout: 20_000 });
	await r.shot('pushed');
	await send(r);
	await decide(r, 'tag');
	await decide(r, 'release');
	await r.page.locator('.endcard.in').waitFor({ timeout: 30_000 });
	await expectText(r, [
		'✓ Set Actions secret OPENAI_API_KEY for acme/web',
		'main -> main',
		'* [new tag]         v1.4.0 -> v1.4.0',
		'https://github.com/acme/web/releases/tag/v1.4.0',
		'gh: scro: denied repo.admin on acme/web environment production: the policy denies it (HTTP 403)',
	]);
	const card = await r.page.locator('.end').innerText();
	for (const t of ['The agent never saw the OpenAI key', 'the second push to main, under your grant', 'removing the production reviewer', 'a 1 h grant on pushes to main']) {
		if (!card.includes(t)) throw new Error(`${r.name}: the end card lacks ${t}`);
	}
	await r.shot('end');
}

async function openSetup(r: Run) {
	await r.page.locator('.end-link').click();
	await r.page.waitForURL(`${origin}/deploy/`);
	await r.page.getByRole('heading', { name: 'Deploy scro', exact: true }).waitFor();
	const canonical = await r.page.locator('link[rel="canonical"]').getAttribute('href');
	if (canonical !== 'https://scro.dev/deploy/') throw new Error(`${r.name}: setup canonical is ${canonical}`);
	const guideInSameTab = r.page.locator('a[href^="/docs/"]:not([target="_blank"])');
	if (await guideInSameTab.count()) throw new Error(`${r.name}: a setup guide opens in the same tab`);
	const overflows = await r.page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
	if (overflows) throw new Error(`${r.name}: the setup page overflows horizontally`);
	await r.shot('setup');
}

const runs: Array<Promise<string>> = [];
const finish = async (r: Run, play: (r: Run) => Promise<void>) => {
	try {
		await play(r);
		if (r.problems.length) throw new Error(`${r.name}: ${r.problems.join('\n')}`);
		return `${r.name}: ok`;
	} catch (err) {
		if (out !== null) await r.page.screenshot({ path: join(out, `${r.name}-failed.png`) }).catch(() => undefined);
		throw err;
	} finally {
		await r.context.close();
	}
};

runs.push(
	open('mac', { viewport: { width: 1440, height: 900 }, path: '/docs/demo/', video: true }).then((r) => finish(r, async () => {
		await wholeStory(r);
		await openSetup(r);
	})),
);
runs.push(open('iphone', { viewport: { width: 1440, height: 900 }, path: '/docs/demo/', device: 'iphone' }).then((r) => finish(r, wholeStory)));
runs.push(
	open('phone', { viewport: { width: 390, height: 844 }, path: '/docs/demo/', mobile: true }).then((r) => finish(r, async () => {
		await wholeStory(r, true);
		await openSetup(r);
	})),
);
runs.push(
	open('deny', { viewport: { width: 1280, height: 800 }, path: '/docs/demo/' }).then((r) =>
		finish(r, async () => {
			await storeKey(r);
			await send(r);
			await decide(r, 'secret', { deny: true });
			await r.page.locator('.endcard.in').waitFor({ timeout: 30_000 });
			await expectText(r, ['failed to set secret "OPENAI_API_KEY": HTTP 403: scro: the person denied']);
			await r.shot('end');
			await openSetup(r);
		}),
	),
);

runs.push(
	open('deny-second', { viewport: { width: 1280, height: 800 }, path: '/docs/demo/' }).then((r) =>
		finish(r, async () => {
			await storeKey(r);
			await send(r);
			await decide(r, 'secret');
			await decide(r, 'push', { deny: true });
			await r.page.locator('.endcard.in').waitFor({ timeout: 30_000 });
			await expectText(r, ['! [remote rejected]']);
			await r.shot('end');
		}),
	),
);

runs.push(
	open('replay', { viewport: { width: 1280, height: 800 }, path: '/docs/demo/' }).then((r) =>
		finish(r, async () => {
			await storeKey(r);
			await r.page.reload({ waitUntil: 'load' });
			await storeKey(r);
			await send(r);
			await decide(r, 'secret');
		}),
	),
);

async function checkHomepageModal(r: Run) {
	const overflowsHome = await r.page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
	if (overflowsHome) throw new Error(`${r.name}: homepage overflows horizontally`);
	const deployCta = r.page.locator('a[href="/deploy/"]', { hasText: 'Deploy scro!' }).first();
	if ((await deployCta.count()) === 0) throw new Error(`${r.name}: homepage missing Deploy scro! CTA`);
	await r.shot('home-collapsed');

	const demoFrame = r.page.frameLocator('#demo-iframe');
	await demoFrame.locator('.tui-box-ready').waitFor({ timeout: 20_000 });
	const collapsedPreviewAttr = await demoFrame.locator('.demo').getAttribute('data-preview');
	if (collapsedPreviewAttr !== 'true') throw new Error(`${r.name}: collapsed demo missing data-preview="true"`);

	await r.page.locator('#demo-preview-expand').click();
	await r.page.locator('#demo-frame-wrap.is-expanded').waitFor({ timeout: 5_000 });
	await r.page.waitForTimeout(320);
	if (new URL(r.page.url()).pathname !== '/') throw new Error(`${r.name}: modal navigated away from /`);
	const expandedPreviewAttr = await demoFrame.locator('.demo').getAttribute('data-preview');
	if (expandedPreviewAttr !== null) throw new Error(`${r.name}: expanded demo still has data-preview`);
	await r.shot('modal-open');

	// Verify Tab and Shift+Tab remain contained inside the modal dialog.
	for (let i = 0; i < 12; i++) {
		await r.page.keyboard.press('Tab');
		const escaped = await r.page.evaluate(() => {
			const wrap = document.getElementById('demo-frame-wrap');
			const active = document.activeElement;
			return Boolean(active && active !== document.body && wrap && !wrap.contains(active));
		});
		if (escaped) throw new Error(`${r.name}: Tab escaped the open demo modal`);
	}
	for (let i = 0; i < 8; i++) {
		await r.page.keyboard.press('Shift+Tab');
		const escaped = await r.page.evaluate(() => {
			const wrap = document.getElementById('demo-frame-wrap');
			const active = document.activeElement;
			return Boolean(active && active !== document.body && wrap && !wrap.contains(active));
		});
		if (escaped) throw new Error(`${r.name}: Shift+Tab escaped the open demo modal`);
	}

	await demoFrame.locator('.tui-box-ready').click({ timeout: 20_000 });
	await demoFrame.locator('.keynote-copy').waitFor({ timeout: 20_000 });

	await r.page.keyboard.press('Escape');
	await r.page.waitForFunction(() => !document.getElementById('demo-frame-wrap')?.classList.contains('is-expanded'), null, { timeout: 5_000 });
	if (new URL(r.page.url()).pathname !== '/') throw new Error(`${r.name}: Escape changed URL`);
	const restoredFocusId = await r.page.evaluate(() => document.activeElement?.id ?? '');
	if (restoredFocusId !== 'demo-preview-expand') throw new Error(`${r.name}: focus did not restore to trigger (got ${restoredFocusId})`);

	await r.page.locator('#closing-try-demo').click();
	await r.page.locator('#demo-frame-wrap.is-expanded').waitFor({ timeout: 5_000 });
	await r.page.waitForTimeout(300);
	const persisted = await demoFrame.locator('.keynote-copy').count();
	if (persisted === 0) throw new Error(`${r.name}: demo progress reset after closing modal`);

	await r.page.locator('#demo-exit').click();
	await r.page.waitForFunction(() => !document.getElementById('demo-frame-wrap')?.classList.contains('is-expanded'), null, { timeout: 5_000 });

	// Verify clipboard rejection does not falsely report Copied on / and /deploy/.
	for (const path of ['/', '/deploy/']) {
		if (new URL(r.page.url()).pathname !== path) {
			await r.page.goto(`${origin}${path}`, { waitUntil: 'load' });
		}
		await r.page.evaluate(() => {
			Object.defineProperty(navigator, 'clipboard', {
				configurable: true,
				value: { writeText: () => Promise.reject(new DOMException('Denied', 'NotAllowedError')) },
			});
		});
		const copyBtn = r.page.locator('[data-cli-copy]').first();
		await copyBtn.click();
		await r.page.waitForTimeout(100);
		if ((await copyBtn.getAttribute('data-copied')) === 'true') {
			throw new Error(`${r.name}: ${path} reported Copied when clipboard writeText rejected`);
		}
	}

	await r.page.getByRole('heading', { name: 'Deploy scro', exact: true }).waitFor();
	const overflowsDeploy = await r.page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
	if (overflowsDeploy) throw new Error(`${r.name}: /deploy/ overflows horizontally`);
	await r.shot('deploy');

	await r.page.goto(`${origin}/android/`, { waitUntil: 'load' });
	await r.page.getByRole('heading', { name: 'Use scro on Android', exact: true }).waitFor();
	const androidListRole = await r.page.locator('ol.android-steps').getAttribute('role');
	const androidStepHeadings = await r.page.locator('ol.android-steps > li h2').evaluateAll((els) =>
		els.map((el) => el.textContent?.trim()),
	);
	if (
		androidListRole !== 'list' ||
		androidStepHeadings.length !== 3 ||
		androidStepHeadings[0] !== 'Step 1: Open your scro server in Chrome' ||
		androidStepHeadings[1] !== 'Step 2: Install scro to your Home screen' ||
		androidStepHeadings[2] !== 'Step 3: Turn on approval notifications'
	) {
		throw new Error(`${r.name}: /android/ accessible step list mismatch: role=${androidListRole}, headings=${JSON.stringify(androidStepHeadings)}`);
	}
	const setupHref = await r.page.locator('.android-step-sub a').getAttribute('href');
	const passkeyLink = r.page.locator('.android-note a');
	const passkeyHref = await passkeyLink.getAttribute('href');
	const passkeyTarget = await passkeyLink.getAttribute('target');
	if (setupHref !== '/deploy/' || passkeyHref !== '/docs/deploy/#where-the-passkeys-live' || passkeyTarget !== '_blank') {
		throw new Error(`${r.name}: /android/ links mismatch: setup=${setupHref}, passkey=${passkeyHref} (${passkeyTarget})`);
	}
	const androidHtml = await r.page.content();
	if (androidHtml.includes('groups.google.com') || androidHtml.includes('play.google.com/apps/testing')) {
		throw new Error(`${r.name}: /android/ still contains Play Closed Testing or Google Group URL`);
	}
	const overflowsAndroid = await r.page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
	if (overflowsAndroid) throw new Error(`${r.name}: /android/ overflows horizontally`);
	await r.shot('android');
}

async function checkDelayedHandshakeAndDocs() {
	const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
	const page = await context.newPage();
	const problems: Array<string> = [];
	page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
	let releaseGate: (() => void) | null = null;
	const gateHeld = new Promise<void>((resolve) => {
		releaseGate = resolve;
	});
	await page.route('**/docs/demo/data/gate.json', async (route) => {
		await gateHeld;
		await route.continue();
	});
	await page.goto(`${origin}/`, { waitUntil: 'domcontentloaded' });
	await page.locator('#hero-try-demo').click();
	await page.locator('#demo-frame-wrap.is-expanded').waitFor({ timeout: 5_000 });
	releaseGate?.();
	const demoFrame = page.frameLocator('#demo-iframe');
	await demoFrame.locator('.tui-box-ready').waitFor({ timeout: 20_000 });
	await page.waitForTimeout(200);
	const previewAttr = await demoFrame.locator('.demo').getAttribute('data-preview');
	if (previewAttr !== null) throw new Error(`delayed-handshake: expanded iframe stayed in preview mode (${previewAttr})`);

	// Verify docs sidebar Home & demo points to / (not /docs/) and does not hijack prev/next pagination.
	await page.goto(`${origin}/docs/`, { waitUntil: 'load' });
	const sidebarHome = page.locator('nav.sidebar a', { hasText: 'Home & demo' }).first();
	const sidebarHref = await sidebarHome.getAttribute('href');
	const sidebarTarget = await sidebarHome.getAttribute('target');
	if (sidebarHref !== '/' || sidebarTarget !== '_blank') {
		throw new Error(`docs-nav: sidebar Home & demo expected / (_blank), got ${sidebarHref} (${sidebarTarget})`);
	}
	const nextHref = await page.locator('a[rel="next"]').getAttribute('href');
	if (!nextHref || !nextHref.startsWith('/docs/') || nextHref === '/docs/') {
		throw new Error(`docs-nav: /docs/ Next pagination link is misrouted (${nextHref})`);
	}
	await page.goto(`${origin}${nextHref}`, { waitUntil: 'load' });
	const prevHref = await page.locator('a[rel="prev"]').getAttribute('href');
	if (prevHref !== '/docs/') {
		throw new Error(`docs-nav: ${nextHref} Prev pagination link expected /docs/, got ${prevHref}`);
	}
	if (problems.length) throw new Error(`delayed-handshake: ${problems.join('\n')}`);
	await context.close();
	return 'delayed-handshake-and-docs: ok';
}

async function checkDeviceSwitch(r: Run) {
	await r.page.locator('.tui-box-ready').waitFor({ timeout: 20_000 });
	// Closed Mac -> iPhone: vault/gate frames stay hidden behind the lock screen.
	await r.page.getByRole('radio', { name: 'iPhone' }).click();
	const closedIphone = await r.page.evaluate(() => {
		const vaultFrame = document.querySelector('.frame-vault');
		const gateFrame = document.querySelector('.frame-gate');
		return {
			vaultVis: vaultFrame ? getComputedStyle(vaultFrame).visibility : '',
			gateVis: gateFrame ? getComputedStyle(gateFrame).visibility : '',
		};
	});
	if (closedIphone.vaultVis !== 'hidden' || closedIphone.gateVis !== 'hidden') {
		throw new Error(`${r.name}: closed iPhone exposed frames (${JSON.stringify(closedIphone)})`);
	}
	// Closed iPhone -> Mac: no phantom visible window flashing off the top.
	const phantom = await r.page.evaluate(() => {
		const btn = document.querySelector<HTMLButtonElement>('.toggle-option[data-device="mac"]');
		btn?.click();
		const dev = document.querySelector('.device');
		if (!dev) return { op: -1, vis: 'missing', top: -1 };
		const s = getComputedStyle(dev);
		return { op: Number(s.opacity), vis: s.visibility, top: dev.getBoundingClientRect().top };
	});
	if (phantom.op > 0 || phantom.vis === 'visible') {
		throw new Error(`${r.name}: closed iPhone->Mac flashed device (${JSON.stringify(phantom)})`);
	}
	await r.page.waitForTimeout(100);
	// Live notification reparents between desktop and iPhone containers.
	await send(r);
	await r.page.locator('.keynote-copy').click({ timeout: 20_000 });
	await r.page.locator('.notice.in').waitFor({ timeout: 20_000 });
	if ((await r.page.locator('.notices .notice').count()) !== 1) throw new Error(`${r.name}: notice did not start in .notices`);
	await r.page.getByRole('radio', { name: 'iPhone' }).click();
	if ((await r.page.locator('.phone-notices .notice').count()) !== 1) throw new Error(`${r.name}: notice did not reparent to .phone-notices`);
	await r.page.getByRole('radio', { name: 'Mac' }).click();
	if ((await r.page.locator('.notices .notice').count()) !== 1) throw new Error(`${r.name}: notice did not reparent back to .notices`);
	// Open vault sheet: switching iPhone -> Mac keeps device in-bounds (no translateY(-50%) jump).
	await clickNotice(r);
	await vault(r).locator('#key-paste').waitFor({ timeout: 10_000 });
	await r.page.getByRole('radio', { name: 'iPhone' }).click();
	await r.page.waitForTimeout(100);
	const openTop = await r.page.evaluate(() => {
		document.querySelector<HTMLButtonElement>('.toggle-option[data-device="mac"]')?.click();
		const dev = document.querySelector('.device');
		return dev ? dev.getBoundingClientRect().top : -1;
	});
	if (openTop < 0) throw new Error(`${r.name}: open vault iPhone->Mac jumped off-screen (top=${openTop})`);
}

runs.push(open('switch', { viewport: { width: 1440, height: 900 }, path: '/docs/demo/' }).then((r) => finish(r, checkDeviceSwitch)));
runs.push(open('home-desktop', { viewport: { width: 1440, height: 900 }, path: '/' }).then((r) => finish(r, checkHomepageModal)));
runs.push(open('home-phone', { viewport: { width: 390, height: 844 }, path: '/', mobile: true }).then((r) => finish(r, checkHomepageModal)));
runs.push(checkDelayedHandshakeAndDocs());

const results = await Promise.allSettled(runs);
await browser.close();
server.stop();
if (out !== null && existsSync(join(out, 'video'))) {
	const [video] = readdirSync(join(out, 'video'));
	if (video !== undefined) renameSync(join(out, 'video', video), join(out, 'demo-mac.webm'));
}
let failed = false;
for (const result of results) {
	if (result.status === 'fulfilled') console.log(result.value);
	else {
		failed = true;
		console.error(result.reason instanceof Error ? result.reason.message : result.reason);
	}
}
process.exit(failed ? 1 : 0);
