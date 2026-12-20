import { lstatSync, readFileSync, writeFileSync } from 'node:fs';

const output = 'verification-advice.json';
const { BASE, CANDIDATE, GITHUB_SHA, GITHUB_RUN_ATTEMPT, EVIDENCE_RESULT, AGENT_RESULT } = process['env'];
let manifest;
try {
  if (EVIDENCE_RESULT !== 'success') throw new Error();
  manifest = JSON.parse(readFileSync('verification-evidence/manifest.json', 'utf8'));
} catch {
  manifest = {
    base: BASE, candidate: CANDIDATE, checker: GITHUB_SHA, attempt: GITHUB_RUN_ATTEMPT,
    reviews: {}, gaps: ['Exact candidate evidence is unavailable'],
  };
}
const { base, candidate, checker, attempt } = manifest;
const reviews = Object.keys(manifest.reviews);

function hasText(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

try {
  if (AGENT_RESULT !== 'success' || !reviews.length) throw new Error();
  const staged = 'critic-output/verification-advice.json';
  const stat = lstatSync(staged);
  if (!stat.isFile() || stat.nlink !== 1 || stat.size > 256_000) throw new Error();
  const report = JSON.parse(readFileSync(staged, 'utf8'));
  if (report.base !== base || report.candidate !== candidate || report.checker !== checker || report.attempt !== attempt
    || Object.keys(report.reviews).length !== reviews.length) throw new Error();
  for (const review of reviews) {
    if (!Object.hasOwn(report.reviews, review)) throw new Error();
    const entry = report.reviews[review];
    if (!['reviewed', 'incomplete'].includes(entry.status)
      || ![entry.evidence, entry.findings, entry.gaps].every(Array.isArray)) throw new Error();
    const scope = manifest.reviews[review];
    const sources = new Set([scope.patch, ...scope.paths]);
    if (manifest.sharedPatch) sources.add(manifest.sharedPatch);
    if (manifest.formalCheck?.details_url) sources.add(manifest.formalCheck.details_url);
    if (!entry.evidence.every(item => item && sources.has(item.source) && hasText(item.observation))
      || !entry.findings.every(item => item && scope.paths.includes(item.path)
        && hasText(item.property) && hasText(item.evidence))
      || !entry.gaps.every(hasText)
      || (entry.status === 'reviewed' && !entry.evidence.length)
      || (entry.status === 'incomplete' && !entry.gaps.length)) throw new Error();
    if (scope.truncated || scope.gaps?.length || manifest.gaps.length) {
      entry.status = 'incomplete';
      if (manifest.reviews[review].truncated) entry.gaps.push('Scoped patch is truncated or contains a binary change');
      entry.gaps.push(...(scope.gaps ?? []), ...manifest.gaps);
    }
  }
  writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
} catch {
  const gaps = ['The critic did not produce a valid report for every selected review', ...manifest.gaps];
  writeFileSync(output, JSON.stringify({ base, candidate, checker, attempt, status: 'incomplete', reviews, gaps }, null, 2) + '\n');
  process.exitCode = 1;
}
