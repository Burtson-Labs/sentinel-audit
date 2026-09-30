import type { Finding, FindingStatus, ScanContext, Severity } from '../types.js';
import { SEVERITIES, STATUSES } from '../types.js';

/**
 * The parts of a report a reader needs before any single finding: counts, the
 * order to work in, and where a cited line lives. Shared by the HTML page,
 * REPORT.md and SUMMARY.md so the three never disagree about what comes first.
 */

export const SEVERITY_ORDER: readonly Severity[] = SEVERITIES;

/** Status order for display: strongest evidence first, the non-findings last. */
export const STATUS_ORDER: readonly FindingStatus[] = STATUSES;

export const STATUS_LABEL: Record<FindingStatus, string> = {
  'proof-confirmed': 'Proof-confirmed',
  'pattern-confirmed': 'Pattern-confirmed',
  plausible: 'Plausible',
  refuted: 'Refuted',
  'triaged-out': 'Triaged out',
};

export const STATUS_MEANING: Record<FindingStatus, string> = {
  'proof-confirmed': 'an executed proof exercised the real code and demonstrated the behaviour',
  'pattern-confirmed': 'the construct was re-read from disk and re-matched; exploitability is unproven',
  plausible: 'reasoned from the code; no executed check established it',
  refuted: 'an executed check disproved the claim; listed, not hidden',
  'triaged-out': 'dismissed as noise, with the reason and a cited location',
};

export const SEVERITY_MEANING: Record<Severity, string> = {
  Blocker: 'do not release',
  High: 'fix before the next release',
  Medium: 'schedule it',
  Low: 'hygiene',
  Info: 'context',
};

const SEVERITY_WEIGHT: Record<Severity, number> = { Blocker: 5, High: 4, Medium: 3, Low: 2, Info: 1 };

export function isLive(f: Finding): boolean {
  return f.status !== 'refuted' && f.status !== 'triaged-out';
}

export function bySeverity(a: Finding, b: Finding): number {
  return SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || b.confidence - a.confidence;
}

export function countByStatus(findings: Finding[]): Record<FindingStatus, number> {
  const out = Object.fromEntries(STATUS_ORDER.map((s) => [s, 0])) as Record<FindingStatus, number>;
  for (const f of findings) out[f.status] += 1;
  return out;
}

/** Severity counts over live findings only: a refuted Blocker is not a Blocker. */
export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const out = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) if (isLive(f)) out[f.severity] += 1;
  return out;
}

/**
 * Work order: live findings ranked by severity weight times verification
 * confidence, so a proven High outranks an unproven one and a Blocker nobody
 * checked does not bury everything else. Refuted and triaged-out come last.
 */
export function priorityOrder(findings: Finding[]): Finding[] {
  const key = (f: Finding): number => (isLive(f) ? SEVERITY_WEIGHT[f.severity] * f.confidence : -1);
  return [...findings].sort((a, b) => key(b) - key(a) || bySeverity(a, b));
}

/** The top of the work order. Info never makes the list. */
export function fixFirst(findings: Finding[], n = 5): Finding[] {
  return priorityOrder(findings)
    .filter((f) => isLive(f) && f.severity !== 'Info')
    .slice(0, n);
}

export function repoName(ctx: ScanContext): string {
  const fromUrl = /([^/:]+?)(?:\.git)?$/.exec(ctx.recon.repoUrl)?.[1];
  return fromUrl && fromUrl !== 'unknown' ? fromUrl : (ctx.root.split('/').pop() ?? 'repository');
}

/**
 * `https://github.com/<owner>/<repo>` when the remote is GitHub, else null.
 * Built only from a strict parse: an odd remote gets no links rather than a
 * link to somewhere unexpected.
 */
export function githubBase(repoUrl: string): string | null {
  const m =
    /^(?:https:\/\/(?:[^@/]+@)?github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/)([A-Za-z0-9-]{1,39})\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?\/?$/.exec(
      repoUrl.trim(),
    );
  if (!m || m[2] === '.' || m[2] === '..') return null;
  return `https://github.com/${m[1]}/${m[2]}`;
}

/** Link to a file (and line) at the scanned commit, or null when none can be built safely. */
export function sourceLink(repoUrl: string, commitSha: string, file: string, line?: number): string | null {
  const base = githubBase(repoUrl);
  if (!base || !/^[0-9a-f]{7,40}$/.test(commitSha)) return null;
  const segments = file.split('/');
  if (segments.some((s) => s === '' || s === '.' || s === '..')) return null;
  const anchor = line !== undefined && Number.isInteger(line) && line > 0 ? `#L${line}` : '';
  return `${base}/blob/${commitSha}/${segments.map(encodeURIComponent).join('/')}${anchor}`;
}

export function commitLink(repoUrl: string, commitSha: string): string | null {
  const base = githubBase(repoUrl);
  return base && /^[0-9a-f]{7,40}$/.test(commitSha) ? `${base}/commit/${commitSha}` : null;
}

/**
 * The bottom-line bullets under a heading that already states the gate: the
 * first bullet's "**Gate: block.**" prefix would only repeat it.
 */
export function verdictLines(bottomLine: string[]): string[] {
  return bottomLine.map((b, i) => (i === 0 ? b.replace(/^\*\*Gate: [^*]+\*\*\s*/, '') : b)).filter((b) => b.trim() !== '');
}

/** An https URL with no whitespace, quotes or angle brackets, else null. Used for any link built from data. */
export function safeHttpsUrl(u: string | undefined): string | null {
  return u && /^https:\/\/[A-Za-z0-9.-]+(?::\d+)?(?:[/?#][^\s"'<>`\\]*)?$/.test(u) ? u : null;
}
