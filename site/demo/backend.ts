/**
 * The demo's fake backend: it answers the gate app's /api/ requests, the
 * vault page's /v1/ requests and the vault relay from what the real gate and
 * proxy process answered when the build played the story
 * (scripts/build-demo.ts). It replays; it decides nothing. A frame is what
 * the pages read at one step of the story; a run is one set of the person's
 * decisions, and the backend follows the run that matches the decisions the
 * viewer made so far.
 */

type Stored = readonly [status: number, hash: string];

export interface Frame {
	readonly name: string;
	readonly at: number;
	readonly get: Readonly<Record<string, Stored>>;
	readonly post: Readonly<Record<string, Stored>>;
	readonly relay: Readonly<Record<string, Stored>>;
}

export interface AgentAnswer {
	readonly decision: 'allow' | 'deny';
	readonly status?: number;
	readonly message?: string;
}

export interface Run {
	readonly decisions: Readonly<Record<string, string>>;
	readonly frames: ReadonlyArray<Frame>;
	readonly agent: Readonly<Record<string, AgentAnswer>>;
	readonly approvals: Readonly<Record<string, string>>;
	readonly notices: Readonly<Record<string, { readonly title: string; readonly body: string }>>;
}

export interface GateFixture {
	readonly storyStart: number;
	readonly keyRequest: { readonly id: string };
	readonly mainRun: Readonly<Record<string, string>>;
	readonly commits: { readonly mainBefore: string; readonly feature: string; readonly changelog: string };
	readonly runs: ReadonlyArray<Run>;
	readonly bodies: Readonly<Record<string, unknown>>;
}

interface Read {
	readonly status: number;
	readonly body: unknown;
}

export interface VaultFixture {
	readonly requestId: string;
	readonly credentialId: string;
	readonly reads: Readonly<Record<string, Read>>;
}

export interface CliLines {
	readonly demoCredentialId: string;
	readonly requestKey: { readonly asked: ReadonlyArray<string>; readonly stored: ReadonlyArray<string> };
}

export interface Answer {
	readonly status: number;
	readonly body: string;
}

const iso = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

/**
 * `value` with every time moved by `delta` ms: a number that reads as a
 * time in ms since 1970, and an ISO time string. The build played the story
 * at fixed times; the demo shows them as if it happened now.
 */
export const shiftTimes = (value: unknown, delta: number): unknown => {
	if (typeof value === 'number') return value > 1.6e12 && value < 2.2e12 ? value + delta : value;
	if (typeof value === 'string') {
		if (!iso.test(value)) return value;
		const moved = new Date(Date.parse(value) + delta).toISOString();
		return value.includes('.') ? moved : moved.replace(/\.\d{3}Z$/, 'Z');
	}
	if (Array.isArray(value)) return value.map((v) => shiftTimes(v, delta));
	if (typeof value === 'object' && value !== null) {
		return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, shiftTimes(v, delta)]));
	}
	return value;
};

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/** The story's beats in order; each one that asks takes a decision. */
export const beats = ['secret', 'push', 'changelog', 'tag', 'release', 'environment'] as const;
export type Beat = (typeof beats)[number];

export interface GateEvents {
	/** The person decided an approval on the vault page or the gate app: approve (with what) or deny. */
	decided(beat: Beat, decision: string): void;
}

export class GateBackend {
	private run: Run;
	private frame: Frame;
	private delta = 0;
	private readonly decisions: Record<string, string> = {};
	/** The grant option the approval page last stored for each approval: its width and minutes, or "once". */
	private readonly chosen = new Map<string, { readonly width: string; readonly minutes: number } | null>();
	private readonly rewrites: ReadonlyArray<readonly [string, string]>;

	constructor(
		private readonly fixture: GateFixture,
		private readonly events: GateEvents,
		rewrites: ReadonlyArray<readonly [string, string]>,
	) {
		const main = fixture.runs.find((r) => sameDecisions(r.decisions, fixture.mainRun));
		if (main === undefined) throw new Error('the gate fixture has no main run');
		this.run = main;
		this.frame = this.frameNamed('start');
		this.rewrites = rewrites;
		this.delta = Date.now() - this.frame.at;
	}

	/** The run the backend follows now. */
	get current(): Run {
		return this.run;
	}

	/** The approval id of a beat, in the run followed now. */
	approvalOf(beat: Beat): string | undefined {
		return this.run.approvals[beat];
	}

	/** The beat an approval id belongs to. */
	beatOf(approvalId: string): Beat | undefined {
		return beats.find((b) => this.run.approvals[b] === approvalId);
	}

	/** Moves the pages to the frame of a story step, its times as of now. */
	show(name: string) {
		this.frame = this.frameNamed(name);
		this.delta = Date.now() - this.frame.at;
	}

	/** Whether the run followed now has a frame of that name. */
	has(name: string): boolean {
		return this.run.frames.some((f) => f.name === name);
	}

	private frameNamed(name: string): Frame {
		const frame = this.run.frames.find((f) => f.name === name);
		if (frame === undefined) throw new Error(`the run has no frame ${name}`);
		return frame;
	}

	/** The frame after `name`: where the build recorded the requests made while `name` showed. */
	private after(name: string): Frame | undefined {
		const at = this.run.frames.findIndex((f) => f.name === name);
		return at === -1 ? undefined : this.run.frames[at + 1];
	}

	private body(stored: Stored | undefined): Answer {
		if (stored === undefined) return { status: 404, body: JSON.stringify({ message: 'not in this demo' }) };
		let text = JSON.stringify(shiftTimes(this.fixture.bodies[stored[1]], this.delta));
		for (const [from, to] of this.rewrites) text = text.replaceAll(from, to);
		return { status: stored[0], body: text };
	}

	/** Takes the person's decision: the backend follows the run with every decision made so far. */
	private decide(beat: Beat, decision: string) {
		this.decisions[beat] = decision;
		const run = this.fixture.runs.find((r) => Object.entries(this.decisions).every(([b, d]) => r.decisions[b] === d) && this.prefers(r));
		if (run === undefined) throw new Error(`no run decides ${JSON.stringify(this.decisions)}`);
		this.run = run;
		this.show(`${beat}:${decision === 'deny' ? 'denied' : 'approved'}`);
		this.events.decided(beat, decision);
	}

	/** Among the runs that match, the one that goes on approving, the story's way. */
	private prefers(run: Run): boolean {
		return Object.entries(run.decisions).every(([b, d]) => b in this.decisions || d !== 'deny');
	}

	gate(method: string, path: string, body: string | null): Answer {
		if (method === 'GET') {
			const stored = this.frame.get[path];
			if (stored === undefined) console.warn(`demo: the gate fixture has no GET ${path}`);
			const answer = this.body(stored);
			// The demo records no policy change, so an approval offers no "from now on".
			return answer.body.includes('"stopAsking"') ? { ...answer, body: JSON.stringify(JSON.parse(answer.body, (k, v: unknown) => (k === 'stopAsking' ? null : v))) } : answer;
		}
		const parsed: unknown = body === null ? null : JSON.parse(body);
		const approvalId = isRecord(parsed) && typeof parsed.approvalId === 'string' ? parsed.approvalId : '';
		const beat = this.beatOf(approvalId);
		const asked = beat === undefined ? undefined : this.after(`${beat}:asked`);
		if (path === '/api/approvals/choose' && isRecord(parsed) && beat !== undefined) {
			const c = parsed.chosen;
			const chosen = isRecord(c) && typeof c.width === 'string' && typeof c.minutes === 'number' ? { width: c.width, minutes: c.minutes } : null;
			this.chosen.set(approvalId, chosen);
			return this.body(asked?.post[`/api/approvals/choose ${chosen === null ? 'once' : `${chosen.width}:${chosen.minutes}`}`]);
		}
		if (path === '/api/approvals/deny' && beat !== undefined) {
			const answer = this.withRun(beat, 'deny', (run) => run.frames.find((f) => f.name === `${beat}:denied`)?.post['/api/approvals/deny']);
			this.decide(beat, 'deny');
			return answer;
		}
		console.warn(`demo: the gate fixture has no ${method} ${path}`);
		return { status: 404, body: JSON.stringify({ message: 'not in this demo' }) };
	}

	/** The vault relay: `approval.begin` and `approval.finish`, as the gate process answered them. */
	relay(name: string, body: string): Answer {
		const parsed: unknown = JSON.parse(body);
		if (name === 'approval.begin' && isRecord(parsed) && typeof parsed.approval_id === 'string') {
			const beat = this.beatOf(parsed.approval_id);
			const chosen = this.chosen.get(parsed.approval_id) ?? null;
			const asked = beat === undefined ? undefined : this.after(`${beat}:asked`);
			return this.body(asked?.relay[`approval.begin ${chosen === null ? 'once' : `${chosen.width}:${chosen.minutes}`}`]);
		}
		if (name === 'approval.finish' && isRecord(parsed)) {
			const beat = beats.find((b) => this.frame.name === `${b}:asked`);
			if (beat === undefined) return { status: 409, body: JSON.stringify({ error: 'not_pending', message: 'this demo has no approval waiting' }) };
			const id = this.run.approvals[beat] ?? '';
			const decision = this.decisionOf(id, parsed.grant);
			const answer = this.withRun(beat, decision, (run) => run.frames.find((f) => f.name === `${beat}:approved`)?.relay['approval.finish']);
			this.decide(beat, decision);
			return answer;
		}
		console.warn(`demo: the relay fixture has no ${name}`);
		return { status: 404, body: JSON.stringify({ error: 'not_found', message: 'not in this demo' }) };
	}

	/** The run's decision for a finish: once, approve, or the grant's width and minutes. */
	private decisionOf(approvalId: string, grant: unknown): string {
		const offersGrant = this.fixture.runs.some((r) => (r.decisions[this.beatOf(approvalId) ?? ''] ?? '').includes(':'));
		if (typeof grant !== 'string') return offersGrant ? 'once' : 'approve';
		const parsed: unknown = JSON.parse(grant);
		const limit = isRecord(parsed) && isRecord(parsed.limit) ? parsed.limit : {};
		const chosen = this.chosen.get(approvalId);
		return `${chosen?.width ?? 'anyCommit'}:${typeof limit.minutes === 'number' ? limit.minutes : 60}`;
	}

	private withRun(beat: Beat, decision: string, pick: (run: Run) => Stored | undefined): Answer {
		const decisions = { ...this.decisions, [beat]: decision };
		const run = this.fixture.runs.find((r) => Object.entries(decisions).every(([b, d]) => r.decisions[b] === d));
		return this.body(run === undefined ? undefined : pick(run));
	}
}

const sameDecisions = (a: Readonly<Record<string, string>>, b: Readonly<Record<string, string>>) =>
	JSON.stringify(Object.entries(a).sort()) === JSON.stringify(Object.entries(b).sort());

/** The vault page's admin API, as the real proxy process answered it in the key beat. */
export class VaultBackend {
	private phase: 'asked' | 'stored' = 'asked';
	private readonly delta: number;
	private stored: { readonly id: string; readonly label: string } | null = null;

	constructor(
		private readonly fixture: VaultFixture,
		private readonly gate: GateBackend,
		private readonly events: { stored(id: string): void },
		private readonly rewrites: ReadonlyArray<readonly [string, string]>,
		/** The vault page's own record of a request (`GET /v1/requests/{id}`), built from the approval's model. */
		private readonly record: (requestId: string) => unknown,
		/** A challenge for an admin action, as the proxy process issues it (docs/formats.md). */
		private readonly issue: (action: unknown) => Promise<{ readonly nonce: string; readonly challenge: string }>,
	) {
		const asked = fixture.reads['asked /v1/credential-requests/{id}']?.body;
		const at = isRecord(asked) && typeof asked.asked_at === 'string' ? Date.parse(asked.asked_at) : Date.now();
		this.delta = Date.now() - at;
	}

	private answer(read: Read | undefined): Answer {
		if (read === undefined) return { status: 404, body: JSON.stringify({ error: 'not_found', message: 'not in this demo' }) };
		let text = JSON.stringify(shiftTimes(read.body, this.delta));
		for (const [from, to] of this.rewrites) text = text.replaceAll(from, to);
		if (this.stored !== null) text = text.replaceAll(this.fixture.credentialId, this.stored.id).replaceAll('demo-label', this.stored.label);
		return { status: read.status, body: text };
	}

	async vault(method: string, path: string, body: string | null): Promise<Answer> {
		const reads = this.fixture.reads;
		if (method === 'GET') {
			if (path.startsWith('/v1/requests/')) {
				const record = this.record(path.slice('/v1/requests/'.length));
				return record === undefined ? { status: 404, body: JSON.stringify({ error: 'not_found', message: 'the proxy process holds no record of this request' }) } : { status: 200, body: JSON.stringify(record) };
			}
			if (path.startsWith('/v1/credential-requests/')) return this.answer(reads[`${this.phase} /v1/credential-requests/{id}`]);
			if (path.startsWith('/v1/audit')) return this.answer(reads[`${this.phase} /v1/audit?limit=50&fetch=exclude`]);
			const read = reads[`${this.phase} ${path}`] ?? reads[path];
			if (read === undefined) console.warn(`demo: the vault fixture has no GET ${path}`);
			return this.answer(read);
		}
		const parsed: unknown = body === null ? null : JSON.parse(body);
		if (path === '/v1/challenges' && isRecord(parsed)) return { status: 200, body: JSON.stringify(await this.issue(parsed.action)) };
		if (path === '/v1/check-key') return this.answer(reads['POST /v1/check-key']);
		if (path === '/v1/actions' && isRecord(parsed) && isRecord(parsed.action) && parsed.action.kind === 'credential.add') {
			const action = parsed.action;
			this.stored = { id: typeof action.id === 'string' ? action.id : this.fixture.credentialId, label: typeof action.label === 'string' ? action.label : '' };
			this.phase = 'stored';
			const answer = this.answer(reads['credential.add']);
			this.events.stored(this.stored.id);
			return answer;
		}
		if (path.startsWith('/v1/relay/') && body !== null) return this.gate.relay(path.slice('/v1/relay/'.length), body);
		console.warn(`demo: the vault fixture has no ${method} ${path}`);
		return { status: 400, body: JSON.stringify({ error: 'bad_request', message: 'not in this demo' }) };
	}
}
