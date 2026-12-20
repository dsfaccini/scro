import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const environment = process['env'];
const { BASE: base, CANDIDATE: candidate, GITHUB_SHA: checker, GITHUB_RUN_ATTEMPT: attempt, RUNNER_TEMP } = environment;
const directory = join(RUNNER_TEMP, 'verification-evidence');
mkdirSync(directory);
const manifest = { base, candidate, checker, attempt, status: 'incomplete', reviews: {}, gaps: [] };

const { GH_TOKEN, ...gitEnvironment } = environment;

function runGit(args, config = {}) {
  return execFileSync('git', args, {
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
    env: { ...gitEnvironment, ...config, GIT_LITERAL_PATHSPECS: '1', GIT_TERMINAL_PROMPT: '0' },
  });
}

function git(...args) {
  return runGit(args);
}

function fetchCandidate() {
  const repository = environment.GITHUB_SERVER_URL + '/' + environment.GITHUB_REPOSITORY;
  const origin = git('config', '--get', 'remote.origin.url').trim();
  if (origin !== repository && origin !== repository + '.git') {
    throw new Error('Evidence checkout origin does not match the workflow repository');
  }
  const authorization = Buffer.from('x-access-token:' + GH_TOKEN).toString('base64');
  runGit(['fetch', '--no-tags', 'origin', candidate], {
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'http.' + origin + '.extraheader',
    GIT_CONFIG_VALUE_0: 'AUTHORIZATION: basic ' + authorization,
  });
}

const services = ['aws', 'cloudflare', 'fly', 'gcp', 'github', 'hetzner', 'railway', 'route'];

const sharedPaths = new Set([
  'gate/packages/core/src/aws/read/url.ts',
  'gate/packages/core/src/aws/read/refusal.ts',
  'gate/packages/core/src/github/classify/json.ts',
]);

function owner(path) {
  if (sharedPaths.has(path) || path.startsWith('proxy/internal/passroute/')) return undefined;
  return services.find(service => [
    `gate/packages/core/src/${service}/`,
    `proxy/internal/${service}/`,
  ].some(prefix => path.startsWith(prefix)));
}

function commonOnly(path) {
  return path.endsWith('.md') || path.endsWith('.test.ts') || path.endsWith('_test.go')
    || path.startsWith('.github/verification-critic/') || path.startsWith('verification/')
    || path === '.github/aw/actions-lock.json' || path === '.github/workflows/formal-verification.yml';
}

function blobAt(commit, path) {
  return git('ls-tree', '-z', commit, '--', path).match(/^100(?:644|755) blob ([a-f0-9]{40})\t/)?.[1] ?? null;
}

function workflowInventory(paths) {
  const locks = new Set();
  for (const path of paths) {
    if (!path.startsWith('.github/workflows/')) continue;
    if (path.endsWith('.lock.yml')) locks.add(path);
    if (!path.endsWith('.md')) continue;
    const lock = path.replace(/\.md$/, '.lock.yml');
    if (blobAt(base, lock) || blobAt(candidate, lock)) locks.add(lock);
  }
  return [...locks].map(lock => {
    const source = lock.replace(/\.lock\.yml$/, '.md');
    const before = { source: blobAt(base, source), lock: blobAt(base, lock) };
    const after = { source: blobAt(candidate, source), lock: blobAt(candidate, lock) };
    return { source, lock, before, after, independentCompile: 'required' };
  });
}

async function collectChecks() {
  const { GITHUB_API_URL, GITHUB_REPOSITORY, GH_TOKEN } = environment;
  const repository = GITHUB_API_URL + '/repos/' + GITHUB_REPOSITORY;
  async function get(url) {
    const response = await fetch(url, {
      headers: { Authorization: 'Bearer ' + GH_TOKEN, Accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(20_000),
    });
    if (!response.ok) throw new Error('GitHub verification evidence query failed');
    return response.json();
  }
  const workflow = await get(repository + '/actions/workflows/formal-verification.yml/runs?head_sha=' + candidate);
  const run = workflow.workflow_runs.find(item => item.head_sha === candidate
    && item.path === '.github/workflows/formal-verification.yml');
  if (!run) {
    manifest.gaps.push('No Formal verification workflow run observed on the exact candidate');
    return;
  }
  const { id, event, status, conclusion, html_url, check_suite_id, run_attempt } = run;
  manifest.verificationRun = { id, event, status, conclusion, html_url, check_suite_id, run_attempt };
  if (![id, run_attempt, check_suite_id].every(Number.isSafeInteger)) throw new Error('Invalid run identity');
  const [jobs, checks] = await Promise.all([
    get(repository + '/actions/runs/' + id + '/attempts/' + run_attempt + '/jobs'),
    get(repository + '/commits/' + candidate + '/check-runs?per_page=100'),
  ]);
  const job = jobs.jobs.find(item => item.name === 'check' && item.head_sha === candidate);
  const check = job && checks.check_runs.find(item => item.head_sha === candidate
    && item.app?.slug === 'github-actions' && item.check_suite?.id === check_suite_id
    && job.check_run_url === repository + '/check-runs/' + item.id);
  if (check) {
    manifest.formalCheck = {
      id: check.id, name: check.name, app: check.app.slug,
      suite: check.check_suite.id, details_url: check.details_url, status: check.status, conclusion: check.conclusion,
    };
  } else {
    manifest.gaps.push('Formal verification job lacks a matching GitHub Actions check and suite');
  }
  if (status !== 'completed' || conclusion !== 'success'
    || job?.status !== 'completed' || job.conclusion !== 'success'
    || check?.status !== 'completed' || check.conclusion !== 'success') {
    manifest.gaps.push('Latest exact-candidate Formal verification run or check is pending, missing or failed');
  }
}

try {
  if (![base, candidate, checker].every(sha => /^[a-f0-9]{40}$/.test(sha ?? ''))) {
    throw new Error('Both inputs must be full lowercase commit SHAs');
  }
  git('merge-base', '--is-ancestor', base, checker);
  fetchCandidate();
  if (git('rev-parse', `${candidate}^{commit}`).trim() !== candidate) {
    throw new Error('Candidate must name a commit directly');
  }
  git('merge-base', '--is-ancestor', base, candidate);
  const diff = ['diff', '--no-ext-diff', '--no-textconv', '--no-renames'];
  const paths = git(...diff, '--name-only', '-z', base, candidate).split('\0').filter(Boolean);
  if (paths.some(path => path.includes('\uFFFD'))) throw new Error('Cannot reliably route a non-UTF-8 changed path');
  const generated = workflowInventory(paths);
  for (const item of generated) {
    item.pair = Boolean(item.before.source) === Boolean(item.before.lock)
      && Boolean(item.after.source) === Boolean(item.after.lock) ? 'paired' : 'missing source or lock';
  }
  manifest.generatedWorkflows = generated;
  const generatedLocks = new Set(generated.map(item => item.lock));
  const common = paths.filter(path => !owner(path) && commonOnly(path));
  const shared = paths.filter(path => !owner(path) && !commonOnly(path) && !generatedLocks.has(path));
  manifest.sharedPaths = shared;
  const affected = services.filter(service => shared.length || paths.some(path => owner(path) === service));

  function writePatch(name, scope) {
    const patch = scope.length ? git(...diff, base, candidate, '--', ...scope) : '';
    const filename = name + '.diff';
    const bytes = Buffer.from(patch);
    const truncated = bytes.length > 100_000 || patch.includes('\nBinary files ');
    writeFileSync(join(directory, filename), bytes.subarray(0, 100_000));
    return { patch: filename, truncated };
  }

  const sharedPatch = writePatch('shared', shared);
  const commonPatch = writePatch('common', common);
  const commonGaps = generated.map(item => item.lock + ': generated body omitted; independently compile the exact source and compare the resulting lock');
  manifest.reviews.common = {
    paths,
    ...commonPatch,
    gaps: commonGaps,
    truncated: commonPatch.truncated || sharedPatch.truncated,
  };
  manifest.sharedPatch = sharedPatch.patch;
  for (const review of affected) {
    const local = paths.filter(path => owner(path) === review);
    const patch = writePatch(review, local);
    manifest.reviews[review] = {
      paths: [...shared, ...local],
      ...patch,
      truncated: patch.truncated || sharedPatch.truncated,
    };
    manifest.reviews.common.truncated ||= patch.truncated;
  }

  try {
    await collectChecks();
  } catch {
    manifest.gaps.push('Could not read exact candidate check or Formal verification runs');
  }
  manifest.status = manifest.gaps.length || Object.values(manifest.reviews).some(review => review.truncated || review.gaps?.length)
    ? 'incomplete' : 'collected';
} catch (error) {
  manifest.gaps.push(error.message.split('\n')[0]);
  process.exitCode = 1;
} finally {
  writeFileSync(join(directory, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
}
