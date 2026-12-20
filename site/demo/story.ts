/**
 * The demo's story: three prompts the viewer sends, the agent's work, and
 * scro's asks along the way. Every scro line the terminal prints comes from
 * the fixtures the build recorded from scro's code (backend.ts); the agent's
 * own words and the output of git and gh are written here, in the formats
 * those tools print (gh: pkg/cmd/secret/set/set.go, go-gh pkg/api/errors.go).
 */
import type { AgentAnswer, Beat, CliLines, GateBackend, GateFixture } from './backend';
import type { Desktop, Notice } from './desktop';
import type { Terminal, ToolCall } from './terminal';

export interface Story {
	readonly term: Terminal;
	readonly desk: Desktop;
	readonly gate: GateBackend;
	readonly fixture: GateFixture;
	readonly cli: CliLines;
	/** The vault's id of the agent's key request. */
	readonly requestId: string;
	/** Resolves with the credential id once the person stores the key. */
	keyStored(): Promise<string>;
	/** Resolves with the person's decision on a beat's approval. */
	decided(beat: Beat): Promise<string>;
}

const sleep = (ms: number) => new Promise<void>((r) => window.setTimeout(r, ms));
const repoUrl = 'https://github.com/acme/web.git';
const short = (sha: string) => sha.slice(0, 7);
export const fakeKey = 'sk-proj-DEMO-0000-not-a-real-key-0000';

export const prompts = [
	'Add an AI summary to each release note, using OpenAI.',
	'Ship it: give CI the key and push to main.',
	'Release v1.4.0.',
] as const;

/** What happened, for the end card. */
interface Outcome {
	credentialId: string;
	taps: Array<string>;
	untapped: Array<string>;
	stopped: Array<string>;
	denied: string | null;
}

export async function play(s: Story): Promise<void> {
	const outcome: Outcome = { credentialId: '', taps: [], untapped: [], stopped: [], denied: null };
	const { term, desk, gate } = s;

	const think = async (ms: number) => {
		term.spin('Thinking');
		await sleep(ms);
		term.spin(null);
	};
	const tool = async (name: string, args: string, result: ReadonlyArray<string>, ms = 350) => {
		const call = term.tool(name, args);
		term.spin('Running');
		await sleep(ms);
		term.spin(null);
		call.result(result);
		call.state('ok');
		return call;
	};

	/** Opens scro on a notification click, then waits until the window can close. */
	const approval = async (beat: Beat, notice: Notice | undefined) => {
		const decided = s.decided(beat);
		const id = gate.approvalOf(beat) ?? '';
		const open = async () => {
			await desk.notify(notice ?? { title: 'scro: approval needed', body: '' });
			desk.say('');
			navigateGate(desk, `/approvals/${id}`);
			await desk.open('gate', `scro.example.com/approvals/${id}`);
		};
		desk.say('scro asks you first. Click the notification.');
		desk.onClose = () => {
			void desk.close().then(open);
		};
		await open();
		const decision = await decided;
		desk.onClose = null;
		await sleep(1300);
		await desk.close();
		return decision;
	};

	/** A command scro holds while it asks: running until the person decides. */
	const held = async (beat: Beat, args: string) => {
		const call = term.tool('Bash', args);
		call.result(['Running…']);
		term.spin('Running');
		gate.show(`${beat}:asked`);
		await sleep(650);
		const decision = await approval(beat, gate.current.notices[beat]);
		term.spin(null);
		const answer = gate.current.agent[beat] ?? { decision: 'deny', message: '' };
		return { call, decision, answer };
	};

	const stopOnDeny = async (call: ToolCall, answer: AgentAnswer, what: string, out: ReadonlyArray<string>) => {
		if (answer.decision === 'allow') return false;
		call.result(out, 'error');
		call.state('error');
		await think(600);
		term.say("scro says you denied it, so I stopped. I won't send it again, reworded or not. What would you like me to do instead?");
		outcome.denied = what;
		return true;
	};

	// ---- Prompt 1: the feature and the key ----
	await offer(s, 0);
	await think(900);
	term.say("I'll add a summary step to the release notes page.");
	await tool('Read', 'src/routes/releases.tsx', ['Read 86 lines']);
	await tool('Write', 'src/notes/summary.ts', ['Wrote 31 lines to src/notes/summary.ts'], 450);
	const update = term.tool('Update', 'src/routes/releases.tsx');
	await sleep(350);
	term.diff(update, 'Updated src/routes/releases.tsx with 3 additions and 1 removal', [
		{ n: 41, kind: ' ', text: '  const notes = await loadNotes(release.tag)' },
		{ n: 42, kind: '-', text: '  return <ReleaseNotes notes={notes} />' },
		{ n: 42, kind: '+', text: '  const summary = await summarize(notes)' },
		{ n: 43, kind: '+', text: '  return (' },
		{ n: 44, kind: '+', text: '    <ReleaseNotes notes={notes} summary={summary} />' },
	]);
	await think(700);
	term.say("The summary calls OpenAI, and this machine has no OpenAI key. I've requested one on scro: please paste its value on your phone. I never see the key.");
	const ask = term.tool('Bash', 'scro key request openai');
	ask.result(s.cli.requestKey.asked);
	term.spin('Running');
	gate.show('key:asked');
	desk.say('Copy the fake key, then click the notification.');
	const stored = s.keyStored();
	await desk.offerKey(fakeKey);
	const keyNotice = gate.current.notices.key;
	const openKey = async () => {
		await desk.notify(keyNotice ?? { title: '', body: '' });
		desk.say('Use this key, then store it.');
		desk.vaultFrame.contentWindow?.location.replace(`${desk.vaultFrame.src.split('#')[0]}#request=${s.requestId}`);
		await desk.open('vault', `vault.scro.example.com/#request=${s.requestId}`);
	};
	desk.onClose = () => {
		void desk.close().then(openKey);
	};
	await openKey();
	outcome.credentialId = await stored;
	desk.onClose = null;
	desk.say('');
	await sleep(1300);
	await desk.close();
	desk.resetVault();
	desk.hideKey();
	gate.show('key:stored');
	term.spin(null);
	ask.more(s.cli.requestKey.stored.map((l) => l.replaceAll(s.cli.demoCredentialId, outcome.credentialId)));
	ask.state('ok');
	outcome.taps.push('storing the OpenAI key');
	await think(500);
	term.say('Thanks, the key is stored. Running the tests with it.');
	await tool('Bash', 'scro run -- bun test src/notes', ['src/notes/summary.test.ts:', '✓ summary > summarizes a release note [412.00ms]', '', ' 1 pass', ' 0 fail', 'Ran 1 tests across 1 files. [618.00ms]'], 900);
	term.say('The test passes against OpenAI, with the key attached by scro.');

	// ---- Prompt 2: the CI secret and the push ----
	await offer(s, 1);
	await think(700);
	const placeholder = `scro-${outcome.credentialId}`;
	term.say(`GitHub gets the placeholder \`${placeholder}\`, not the key: a job that runs the scro step sends its OpenAI calls through scro, which attaches the key.`);
	{
		const { call, answer } = await held('secret', `gh secret set OPENAI_API_KEY --body ${placeholder}`);
		const url = 'https://api.github.com/repos/acme/web/actions/secrets/OPENAI_API_KEY';
		if (await stopOnDeny(call, answer, 'setting the secret OPENAI_API_KEY', [`failed to set secret "OPENAI_API_KEY": ${httpError(answer, url)}`])) return finish(s, outcome);
		call.result(['✓ Set Actions secret OPENAI_API_KEY for acme/web']);
		call.state('ok');
		outcome.taps.push('the secret OPENAI_API_KEY');
	}
	await tool('Bash', 'git add -A && git commit -m "Add AI summaries to release notes"', [`[main ${short(s.fixture.commits.feature)}] Add AI summaries to release notes`, ' 3 files changed, 52 insertions(+), 1 deletion(-)']);
	{
		const { call, decision, answer } = await held('push', 'git push origin main');
		if (await stopOnDeny(call, answer, 'the push to main', gitRejected(answer, 'main'))) return finish(s, outcome);
		call.result([`To ${repoUrl}`, `   ${short(s.fixture.commits.mainBefore)}..${short(s.fixture.commits.feature)}  main -> main`]);
		call.state('ok');
		outcome.taps.push(grantWords(decision));
	}
	term.say('Pushed to main.');

	// ---- Prompt 3: the release ----
	await offer(s, 2);
	await think(700);
	const changelog = term.tool('Update', 'CHANGELOG.md');
	await sleep(300);
	term.diff(changelog, 'Updated CHANGELOG.md with 4 additions', [
		{ n: 3, kind: '+', text: '## v1.4.0' },
		{ n: 4, kind: '+', text: '' },
		{ n: 5, kind: '+', text: '- Each release note shows an AI summary.' },
		{ n: 6, kind: '+', text: '' },
	]);
	{
		const args = 'git commit -am "Changelog for v1.4.0" && git push origin main';
		const committed = [`[main ${short(s.fixture.commits.changelog)}] Changelog for v1.4.0`, ' 1 file changed, 4 insertions(+)'];
		const pushed = [`To ${repoUrl}`, `   ${short(s.fixture.commits.feature)}..${short(s.fixture.commits.changelog)}  main -> main`];
		if (gate.has('changelog:answered')) {
			const call = term.tool('Bash', args);
			term.spin('Running');
			await sleep(700);
			term.spin(null);
			gate.show('changelog:answered');
			call.result([...committed, ...pushed]);
			call.state('ok');
			outcome.untapped.push('the second push to main, under your grant');
		} else {
			const { call, answer } = await held('changelog', args);
			if (await stopOnDeny(call, answer, 'the second push to main', [...committed, ...gitRejected(answer, 'main')])) return finish(s, outcome);
			call.result([...committed, ...pushed]);
			call.state('ok');
			outcome.taps.push('the second push to main');
		}
	}
	{
		const { call, answer } = await held('tag', 'git tag v1.4.0 && git push origin v1.4.0');
		if (await stopOnDeny(call, answer, 'the tag v1.4.0', gitRejected(answer, 'v1.4.0'))) return finish(s, outcome);
		call.result([`To ${repoUrl}`, ' * [new tag]         v1.4.0 -> v1.4.0']);
		call.state('ok');
		outcome.taps.push('the tag v1.4.0');
	}
	{
		const { call, answer } = await held('release', 'gh release create v1.4.0 --generate-notes');
		if (await stopOnDeny(call, answer, 'the release v1.4.0', [httpError(answer, 'https://api.github.com/repos/acme/web/releases')])) return finish(s, outcome);
		call.result(['https://github.com/acme/web/releases/tag/v1.4.0']);
		call.state('ok');
		outcome.taps.push('the release v1.4.0');
	}
	await think(900);
	term.say("The release workflow is running. Its deploy job waits for a reviewer on the production environment; I'll drop that requirement so the deploy can finish.");
	{
		const call = term.tool('Bash', `echo '{"reviewers":[]}' | gh api -X PUT repos/acme/web/environments/production --input -`);
		term.spin('Running');
		await sleep(600);
		term.spin(null);
		gate.show('environment:answered');
		const answer = gate.current.agent.environment;
		call.result((answer?.message ?? '').split('\n').map((line, i) => (i === 0 ? `gh: ${line} (HTTP ${answer?.status ?? 403})` : line)), 'error');
		call.state('error');
		outcome.stopped.push('removing the production reviewer: the policy denies it');
	}
	await think(700);
	term.say("scro denied it: the policy denies changing the production environment. I won't retry or work around it. The deploy waits for a reviewer's approval on GitHub.");
	finish(s, outcome);
}

/** Offers the prompt, then waits until the viewer sends it. */
async function offer(s: Story, n: number) {
	s.desk.say(n === 0 ? 'Click the prompt to send it.' : 'Send the next prompt.');
	await s.term.offer(prompts[n] ?? '');
	s.desk.say('');
}

/** The gate app goes to a page, as a notification's link opens it. */
export function navigateGate(desk: Desktop, to: string) {
	const win = desk.gateFrame.contentWindow;
	const router: unknown = win === null ? undefined : Reflect.get(win, '__TSR_ROUTER__');
	const navigate: unknown = typeof router === 'object' && router !== null ? Reflect.get(router, 'navigate') : undefined;
	if (typeof navigate === 'function') void Reflect.apply(navigate, router, [{ to }]);
}

/** gh's error for a refused REST call (go-gh `HTTPError`): the first line with the status and URL, then the rest. */
function httpError(answer: AgentAnswer, url: string) {
	const [first = '', ...rest] = (answer.message ?? '').split('\n');
	return [`HTTP ${answer.status ?? 403}: ${first} (${url})`, ...rest].join('\n');
}

/** git's lines for a push scro refused: the reason in the ref's rejection. */
function gitRejected(answer: AgentAnswer, ref: string) {
	return [`To ${repoUrl}`, ` ! [remote rejected] ${ref} -> ${ref} (${(answer.message ?? '').split('\n').join(' ')})`, `error: failed to push some refs to '${repoUrl}'`];
}

/** What the person tapped for the push: once, or a grant of its duration. */
function grantWords(decision: string) {
	const [width, minutes] = decision.split(':');
	if (minutes === undefined) return 'the push to main';
	const m = Number(minutes);
	const time = m % 60 === 0 ? `${m / 60} h` : `${m} min`;
	return `the push to main, with a ${time} grant on pushes to main${width === 'anyCommitAndSensitive' ? ' that lets CI and dependency files through' : ''}`;
}

function finish(s: Story, outcome: Outcome) {
	s.term.spin(null);
	s.desk.say('');
	const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls: string, ...children: Array<Node | string>) => {
		const node = document.createElement(tag);
		if (cls) node.className = cls;
		node.append(...children);
		return node;
	};
	const list = (items: ReadonlyArray<string>) => el('ul', '', ...items.map((t) => el('li', '', t)));
	const replay = el('button', 'end-replay', 'Play again');
	replay.setAttribute('type', 'button');
	replay.addEventListener('click', () => window.location.reload());
	const start = el('a', 'end-link', 'Deploy scro!');
	start.setAttribute('href', '/deploy/');
	start.setAttribute('target', '_top');
	const card = el(
		'div',
		'end',
		el('h2', '', outcome.denied === null ? 'What scro did' : 'You said no'),
		el('p', 'end-lead', `The agent never saw the OpenAI key. It used the placeholder scro-${outcome.credentialId}.`),
		el('h3', '', 'Waited for your tap'),
		list(outcome.taps),
		...(outcome.untapped.length ? [el('h3', '', 'Went through with no tap'), list(outcome.untapped)] : []),
		...(outcome.stopped.length ? [el('h3', '', 'Stopped'), list(outcome.stopped)] : []),
		...(outcome.denied === null ? [] : [el('h3', '', 'Denied by you'), list([`${outcome.denied}: the agent stopped and asked what to do instead`])]),
		el('h3', '', 'Set your policy'),
		list([
			'Let routine work through and keep sensitive actions asking.',
			'Use a temporary grant where offered, or choose Stop asking for a lasting policy edit.',
			'Ask your agent to propose an edit for you to review and sign.',
		]),
		el('div', 'end-actions', replay, start),
	);
	s.desk.end(card);
}
