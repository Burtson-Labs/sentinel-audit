import { createHash } from 'node:crypto';
import type { ConfidenceAssessment, Finding, FindingStatus, ScanContext, Severity } from '../types.js';
import type { Profile } from '../profile.js';
import { band } from './confidence.js';
import {
  SEVERITY_MEANING,
  SEVERITY_ORDER,
  STATUS_LABEL,
  STATUS_MEANING,
  STATUS_ORDER,
  bySeverity,
  commitLink,
  countBySeverity,
  countByStatus,
  fixFirst,
  isLive,
  priorityOrder,
  verdictLines,
  repoName,
  githubBase,
  safeHttpsUrl,
  sourceLink,
} from './digest.js';
import { ICONS, ICON_CDN, iconSvg, type IconName } from './icons.js';

/**
 * The HTML report: one self-contained page, written on every run.
 *
 * Order is the order a reader needs it in: the verdict, the counts, what to fix
 * first, then the findings (long parts collapsed), then the refuted and
 * triaged-out candidates, which stay in the report on purpose, then the
 * reasoning behind the score.
 *
 * Everything that came from the audited repository or a model is untrusted and
 * goes through `esc()`; no value from a finding reaches a script, a style, an
 * event handler or a URL scheme. A Content-Security-Policy pins scripts to the
 * one inline script by hash and forbids every request except the icons, so an
 * escaping bug still could not run code or send data anywhere.
 *
 * Icons are Burtson Icons. `icons: 'inline'` (the default) embeds them and the
 * page makes no request at all: an audit artefact that phones home when opened
 * is not an audit artefact. `'cdn'` (`--html-icons cdn`) references them on
 * icons.burtson.ai instead; that is then the only request the page makes, it
 * carries nothing about the report, and a failed load only removes decoration.
 */

export interface HtmlOptions {
  icons?: 'cdn' | 'inline';
  /** Sentinel version, shown in the footer. */
  toolVersion?: string;
  /** Report date; defaults to today. Fixed in tests. */
  date?: string;
}

const STATUS_ICON: Record<FindingStatus, IconName> = {
  'proof-confirmed': 'shield-proof',
  'pattern-confirmed': 'shield-pattern',
  plausible: 'shield-question',
  refuted: 'shield-refuted',
  'triaged-out': 'eye-off',
};

const GATE: Record<ConfidenceAssessment['gateDecision'], { label: string; icon: IconName }> = {
  block: { label: 'Blocked', icon: 'shield-alert' },
  'pass-with-conditions': { label: 'Passes with conditions', icon: 'alert-triangle' },
  pass: { label: 'Passes', icon: 'check-circle' },
};

export function renderHtml(ctx: ScanContext, findings: Finding[], profile: Profile, c: ConfidenceAssessment, options: HtmlOptions = {}): string {
  const mode = options.icons ?? 'inline';
  const date = options.date ?? new Date().toISOString().slice(0, 10);
  const name = repoName(ctx);
  const byStatus = countByStatus(findings);
  const bySev = countBySeverity(findings);
  const live = findings.filter(isLive).sort(bySeverity);
  const refuted = findings.filter((f) => f.status === 'refuted').sort(bySeverity);
  const triaged = findings.filter((f) => f.status === 'triaged-out').sort(bySeverity);
  const first = fixFirst(findings);
  const priority = new Map(priorityOrder(findings).map((f, i) => [f.id, i]));
  const gate = GATE[c.gateDecision];
  const commitHref = commitLink(ctx.recon.repoUrl, ctx.recon.commitSha);
  const repoHref = githubBase(ctx.recon.repoUrl) ?? safeHttpsUrl(ctx.recon.repoUrl.replace(/\.git$/, ''));
  const link = (f: string, line?: number): string | null => sourceLink(ctx.recon.repoUrl, ctx.recon.commitSha, f, line);

  const csp = [
    "default-src 'none'",
    mode === 'cdn' ? 'img-src https://icons.burtson.ai' : 'img-src data:',
    "style-src 'unsafe-inline'",
    `script-src 'sha256-${createHash('sha256').update(JS).digest('base64')}'`,
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${esc(csp)}">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<title>Sentinel Audit: ${esc(name)}</title>
<style>${CSS}${iconCss(mode)}</style>
</head>
<body>
<a class="skip" href="#findings">Skip to findings</a>
<header class="masthead">
  <div class="wrap bar">
    <p class="brand">${icon('shield-scan')}<span>Sentinel Audit</span></p>
    <p class="by">${icon('burtson-labs-vial')}<span>Burtson Labs</span></p>
  </div>
</header>

<main class="wrap">
  <section class="hero" aria-labelledby="title">
    <p class="kicker">Repository audit</p>
    <h1 id="title">${repoHref ? `<a href="${esc(repoHref)}">${esc(name)}</a>` : esc(name)}</h1>
    <dl class="facts">
      <div><dt>Commit</dt><dd>${commitHref ? `<a href="${esc(commitHref)}"><code>${esc(ctx.recon.commitSha.slice(0, 12))}</code></a>` : `<code>${esc(ctx.recon.commitSha.slice(0, 12))}</code>`}</dd></div>
      <div><dt>Branch</dt><dd>${icon('git-branch')}<code>${esc(ctx.recon.branch)}</code></dd></div>
      <div><dt>Date</dt><dd>${esc(date)}</dd></div>
      <div><dt>Profile</dt><dd>${esc(profile.title)}</dd></div>
      <div><dt>Analysis</dt><dd>${ctx.llm.available ? `rules, proofs and model review (${ctx.llm.calls} call${ctx.llm.calls === 1 ? '' : 's'})` : 'rules and proofs; no model pass'}</dd></div>
    </dl>
  </section>

  <section class="verdict gate-${esc(c.gateDecision)}" aria-labelledby="verdict">
    <h2 id="verdict">${icon(gate.icon)}Gate: ${esc(gate.label)}</h2>
    <ul>${verdictLines(c.bottomLine).map((b) => `<li>${mdLite(b)}</li>`).join('')}</ul>
    <p class="small">${esc(c.gateReason)}</p>
  </section>

  <nav class="toc" aria-label="Sections">
    <a href="#fix-first">Fix first</a><a href="#findings">Findings ${live.length}</a><a href="#refuted">Refuted ${refuted.length}</a><a href="#triaged">Triaged out ${triaged.length}</a><a href="#details">Score and plan</a>
  </nav>

  <section class="glance" aria-label="At a glance">
    <div class="tile">
      <h2>Verification</h2>
      ${stackedBar(
        STATUS_ORDER.map((s) => ({ key: `st-${s}`, label: STATUS_LABEL[s], n: byStatus[s] })),
        'Findings by verification status',
      )}
      <ul class="legend">${STATUS_ORDER.map((s) => `<li><span class="sw st-${s}" aria-hidden="true"></span>${icon(STATUS_ICON[s])}<span class="lbl">${STATUS_LABEL[s]}</span><span class="n">${byStatus[s]}</span><span class="hint">${esc(STATUS_MEANING[s])}</span></li>`).join('')}</ul>
    </div>
    <div class="tile">
      <h2>Severity <span class="small">live findings</span></h2>
      ${stackedBar(
        SEVERITY_ORDER.map((s) => ({ key: `sev-${s.toLowerCase()}`, label: s, n: bySev[s] })),
        'Live findings by severity',
      )}
      <ul class="legend">${SEVERITY_ORDER.map((s) => `<li><span class="sw sev-${s.toLowerCase()}" aria-hidden="true"></span><span class="lbl">${s} <span class="small">${esc(SEVERITY_MEANING[s])}</span></span><span class="n">${bySev[s]}</span></li>`).join('')}</ul>
    </div>
    <div class="tile scores">
      <h2>${icon('gauge')}Scores</h2>
      ${score('Overall', c.overallScore)}
      ${score('Security posture', c.securityPostureScore)}
      <p class="share"><strong>${Math.round(c.evidenceQuality.verifiedShare * 100)}%</strong> of live findings confirmed by a check that ran; <strong>${Math.round(c.evidenceQuality.provenShare * 100)}%</strong> by an executed proof.</p>
    </div>
  </section>

  <section id="fix-first" class="panel" aria-labelledby="fix-first-h">
    <h2 id="fix-first-h">${icon('list-checks')}Fix first</h2>
    ${first.length === 0
      ? '<p>No live finding above Info. Nothing needs fixing before the next release.</p>'
      : `<p class="small">Ranked by severity and by how strongly each finding was verified, so a proven High comes before an unproven one.</p>
    <ol class="fixlist">${first.map((f) => `<li>
      ${sevChip(f.severity)}${statusChip(f.status)}
      <a class="t" href="#${esc(anchor(f.id))}"><span class="id">${esc(f.id)}</span> ${esc(f.title)}</a>
      ${f.locations[0] ? `<span class="loc">${locLink(f.locations[0].file, f.locations[0].startLine, link)}</span>` : ''}
    </li>`).join('')}</ol>`}
  </section>

  <section id="findings" aria-labelledby="findings-h">
    <div class="sechead">
      <h2 id="findings-h">${icon('report-findings')}Findings <span class="count">${live.length}</span></h2>
      <p class="small">Evidence and the plain-language impact are shown; verification, proof and fix plan open on demand.</p>
    </div>
    <div class="toolbar" id="toolbar" hidden>
      <div class="group" role="group" aria-label="Filter by status">${icon('filter')}
        <button type="button" class="chip" data-filter-status="" aria-pressed="true">All</button>
        ${(['proof-confirmed', 'pattern-confirmed', 'plausible'] as const).filter((s) => byStatus[s] > 0).map((s) => `<button type="button" class="chip" data-filter-status="${s}" aria-pressed="false">${STATUS_LABEL[s]} ${byStatus[s]}</button>`).join('')}
      </div>
      <div class="group" role="group" aria-label="Filter by severity">
        <button type="button" class="chip" data-filter-severity="" aria-pressed="true">Any severity</button>
        ${SEVERITY_ORDER.filter((s) => bySev[s] > 0).map((s) => `<button type="button" class="chip" data-filter-severity="${s}" aria-pressed="false">${s} ${bySev[s]}</button>`).join('')}
      </div>
      <label class="sort">Sort <select id="sort">
        <option value="priority">Fix order</option><option value="severity">Severity</option><option value="status">Verification</option><option value="id">ID</option>
      </select></label>
      <p class="shown" id="shown" aria-live="polite"></p>
    </div>
    <div id="cards">
      ${live.length === 0 ? '<p class="panel">No live findings.</p>' : live.map((f) => findingCard(f, priority.get(f.id) ?? 0, link)).join('\n')}
    </div>
  </section>

  <section id="refuted" class="aside" aria-labelledby="refuted-h">
    <h2 id="refuted-h">${icon('shield-refuted')}Refuted <span class="count">${refuted.length}</span></h2>
    <p class="small">Raised by a rule or a scanner, then disproved by an executed check. Kept so the refutation can be audited rather than taken on trust, and so the same pattern is not re-reported next time.</p>
    ${refuted.length === 0 ? '<p class="small">None.</p>' : refuted.map((f) => findingCard(f, priority.get(f.id) ?? 0, link)).join('\n')}
  </section>

  <section id="triaged" class="aside" aria-labelledby="triaged-h">
    <h2 id="triaged-h">${icon('eye-off')}Triaged out <span class="count">${triaged.length}</span></h2>
    <p class="small">Dismissed as noise. Each states the reason and cites a location, so a suppression you disagree with is visible and reversible.</p>
    ${triaged.length === 0 ? '<p class="small">None.</p>' : triaged.map((f) => findingCard(f, priority.get(f.id) ?? 0, link)).join('\n')}
  </section>

  <section id="details" class="panel" aria-labelledby="details-h">
    <h2 id="details-h">${icon('scale')}Score and plan</h2>
    <details>
      <summary>Why ${c.overallScore}/10 (${esc(band(c.overallScore))})</summary>
      <h3>Why not lower</h3>
      <ul>${c.whyNotLower.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
      <h3>Why not higher</h3>
      <ul>${c.whyNotHigher.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
      ${c.signals.length > 0 ? `<h3>Signals</h3><dl class="signals">${c.signals.map((s) => `<dt>${esc(s.signal)}</dt><dd>${esc(s.interpretation)}</dd>`).join('')}</dl>` : ''}
    </details>
    ${c.riskMatrix.length > 0
      ? `<details>
      <summary>Risk matrix (${c.riskMatrix.length})</summary>
      <div class="tablescroll"><table>
        <thead><tr><th scope="col">ID</th><th scope="col">Risk</th><th scope="col">Likelihood</th><th scope="col">Impact</th><th scope="col">Level</th></tr></thead>
        <tbody>${c.riskMatrix.map((r) => `<tr><td><a href="#${esc(anchor(r.id))}"><code>${esc(r.id)}</code></a></td><td>${esc(r.risk)}</td><td>${esc(r.likelihood)}</td><td>${esc(r.impact)}</td><td>${esc(r.level)}</td></tr>`).join('')}</tbody>
      </table></div>
      <p class="small">Likelihood comes from verification strength: an executed proof is High, a confirmed factual claim Medium, an unproven claim Low.</p>
    </details>`
      : ''}
    <details>
      <summary>Remediation plan</summary>
      ${c.remediationPhases.map((p) => `<h3>${esc(p.phase)} <span class="small">${esc(p.estimate)}</span></h3><ul>${p.items.slice(0, 12).map((i) => `<li>${esc(i)}</li>`).join('')}${p.items.length > 12 ? `<li class="small">+${p.items.length - 12} more in REPORT.md</li>` : ''}</ul>`).join('')}
    </details>
    <details>
      <summary>What was scanned</summary>
      <dl class="kv">
        <dt>Languages</dt><dd>${esc(ctx.recon.languages.slice(0, 5).map((l) => `${l.language} ${l.loc.toLocaleString('en-US')} LOC`).join(' · ') || 'none detected')}</dd>
        <dt>Frameworks</dt><dd>${esc(ctx.recon.frameworks.join(' · ') || 'none detected')}</dd>
        <dt>Size</dt><dd>${ctx.recon.totalFiles.toLocaleString('en-US')} files · ${ctx.recon.totalLoc.toLocaleString('en-US')} LOC</dd>
        <dt>Tests</dt><dd>${ctx.recon.testFileCount} test / ${ctx.recon.sourceFileCount} source modules</dd>
        <dt>Dependencies</dt><dd>${ctx.deps.total} installed · ${ctx.deps.advisories.length} advisory record(s) · ${esc(ctx.deps.auditCommand ?? 'audit unavailable')}</dd>
        <dt>CI</dt><dd>${ctx.ci.workflows.length} workflow(s) · gates: ${esc(gateList(ctx))}</dd>
        <dt>Proofs</dt><dd>${icon('sandbox-lock')}${esc(ctx.proofs?.note ?? 'not recorded')}</dd>
        <dt>Model pass</dt><dd>${esc(ctx.llm.note)}</dd>
      </dl>
      <p class="small">COVERAGE.md lists what this scan did not examine.</p>
    </details>
  </section>
</main>

<footer class="wrap foot">
  <p>Sentinel Audit${options.toolVersion ? ` ${esc(options.toolVersion)}` : ''} · profile <code>${esc(profile.id)}</code> · commit <code>${esc(ctx.recon.commitSha)}</code> · scan ${esc(ctx.startedAt)} to ${esc(ctx.finishedAt ?? 'n/a')}</p>
  <p>Companion files: REPORT.md, SUMMARY.md, CONFIDENCE.md, COVERAGE.md, report.sarif, findings/*.json. Proof scripts are under proofs/ next to this file.</p>
  <p>${mode === 'cdn' ? 'Icons load from icons.burtson.ai; the page makes no other request.' : 'This page makes no network requests.'} Icons: Burtson Icons (ISC).</p>
</footer>

<script>${JS}</script>
</body>
</html>
`;
}

function findingCard(f: Finding, priority: number, link: (file: string, line?: number) => string | null): string {
  const proof = f.verification.proof;
  const locs = f.locations.slice(0, 6);
  const agent = f.fixPlan.agentExecutable;
  const refuted = f.status === 'refuted';
  const triaged = f.status === 'triaged-out';
  return `<article class="finding st-${f.status}${isLive(f) ? '' : ' dim'}" id="${esc(anchor(f.id))}" data-status="${f.status}" data-severity="${f.severity}" data-priority="${priority}" data-sev-rank="${SEVERITY_ORDER.indexOf(f.severity)}" data-status-rank="${STATUS_ORDER.indexOf(f.status)}" data-id="${esc(f.id)}" data-agent="${agent ? 'yes' : 'no'}">
  <header>
    <p class="chips">${sevChip(f.severity)}${statusChip(f.status)}<span class="id">${esc(f.id)}</span><span class="meta">${esc(f.type)} · ${esc(f.affectedArea)} · effort ${esc(f.effortEstimate)} · confidence ${f.confidence.toFixed(2)}</span>${agent ? `<span class="agentable">${icon('agent')}agent-fixable</span>` : ''}</p>
    <h3>${esc(f.title)}</h3>
    ${locs.length > 0 ? `<p class="locs">${icon('file-code')}${locs.map((l) => locLink(l.file, l.startLine, link)).join(', ')}${f.locations.length > locs.length ? ` <span class="small">+${f.locations.length - locs.length} more</span>` : ''}</p>` : ''}
  </header>
  ${refuted ? `<div class="block"><h4>Why it was refuted</h4><p>${esc(f.verification.notes)}</p></div>` : ''}
  ${triaged && f.triage ? `<div class="block"><h4>Why it was dismissed</h4><p>${esc(f.triage.reason)}</p><p class="small">Cited: <code>${esc(f.triage.evidenceCited)}</code> · by ${esc(f.triage.by)}</p></div>` : ''}
  ${isLive(f) ? `<div class="block"><h4>What this means</h4><p>${esc(f.whyThisMatters)}</p></div>` : ''}
  <div class="block"><h4>Evidence</h4><p class="mono">${esc(f.evidence)}</p></div>
  <details>
    <summary>${icon(STATUS_ICON[f.status])}How it was checked <span class="small">${esc(f.verification.method)} · ${esc(f.verification.claimType)} claim · result ${esc(f.verification.result)}</span></summary>
    ${f.status === 'pattern-confirmed' ? '<p class="small">Pattern-confirmed: the construct was re-read from disk and re-matched. That establishes the pattern, not its exploitability.</p>' : ''}
    ${f.verification.checks.length > 0 ? `<ul class="checks">${f.verification.checks.slice(0, 8).map((chk) => `<li class="chk-${esc(chk.outcome)}"><span class="outcome">${chk.outcome === 'pass' ? 'held' : chk.outcome === 'fail' ? 'did not hold' : 'skipped'}</span> ${esc(chk.description)}<br><span class="mono small">${esc(chk.detail)}</span></li>`).join('')}</ul>` : ''}
    ${proof
      ? `<div class="proof">
      <p><strong>Proof</strong> <code>${esc(proof.path)}</code>: verdict <span class="pv pv-${esc(proof.verdict)}">${esc(proof.verdict)}</span> in ${Number(proof.durationMs)} ms, exit ${esc(String(proof.exitCode))}${proof.sandbox ? `, ${esc(proof.sandbox)}` : ''}</p>
      <p>${icon('terminal')}Re-run from the report directory: <code>${esc(proof.command)}</code></p>
      <p class="small">The proof executes the audited repository's code; run it in a sandbox if you do not trust that code.</p>
      <dl class="po"><dt>Predicted</dt><dd>${esc(proof.predicted)}</dd><dt>Observed</dt><dd>${esc(proof.observed)}</dd></dl>
      ${proof.stdoutExcerpt ? `<pre>${esc(proof.stdoutExcerpt)}</pre>` : ''}
    </div>`
      : ''}
    <p class="note">${esc(f.verification.notes)}</p>
  </details>
  ${isLive(f)
    ? `<details>
    <summary>${icon('wrench')}Fix plan <span class="small">${agent ? 'agent-executable' : 'needs a human decision'} · risk ${esc(f.fixPlan.risk)} · ${esc(f.fixPlan.estimatedDiffSize)}</span></summary>
    <h4>Recommendation</h4>
    <p>${esc(f.recommendation)}</p>
    <h4>Approach</h4>
    <p>${esc(f.fixPlan.strategy)}</p>
    ${agent ? '' : `<p class="small">Not automated: ${esc(f.fixPlan.notAgentExecutableReason ?? 'no reason recorded')}</p>`}
    ${f.fixPlan.files.length > 0 ? `<h4>Files</h4><ul>${f.fixPlan.files.slice(0, 8).map((x) => `<li><code>${esc(x.path)}</code>: ${esc(x.change)}</li>`).join('')}</ul>` : ''}
    ${f.acceptanceCriteria.length > 0 ? `<h4>Done when</h4><ul class="done">${f.acceptanceCriteria.map((a) => `<li>${esc(a)}</li>`).join('')}</ul>` : ''}
    ${f.fixPlan.acceptanceTests.length > 0 ? `<h4>Tests to add</h4><ul>${f.fixPlan.acceptanceTests.map((t) => `<li><code>${esc(t.path)}</code>: ${esc(t.description)}</li>`).join('')}</ul>` : ''}
  </details>`
    : ''}
  <details>
    <summary>${icon('scale')}Standards and context</summary>
    <p>${esc(f.standardMapping)}</p>
    ${f.standards.controls.length > 0 ? `<ul>${f.standards.controls.map((ctl) => `<li>${safeHttpsUrl(ctl.url) ? `<a href="${esc(ctl.url)}">${esc(ctl.id)}</a>` : esc(ctl.id)}: ${esc(ctl.title)}</li>`).join('')}</ul>` : ''}
    <p class="small">Labels: ${f.suggestedLabels.map((l) => `<code>${esc(l)}</code>`).join(' ') || 'none'}${f.dependenciesRelated.length > 0 ? ` · related: ${f.dependenciesRelated.map((d) => `<a href="#${esc(anchor(d))}">${esc(d)}</a>`).join(', ')}` : ''}${f.ruleId ? ` · rule <code>${esc(f.ruleId)}</code>` : ''}</p>
    ${f.notes && f.notes.length > 0 ? `<ul class="small">${f.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
  </details>
</article>`;
}

function stackedBar(parts: Array<{ key: string; label: string; n: number }>, label: string): string {
  const total = parts.reduce((a, p) => a + p.n, 0);
  if (total === 0) return `<div class="stack empty" role="img" aria-label="${esc(label)}: none"></div>`;
  const desc = parts.filter((p) => p.n > 0).map((p) => `${p.label} ${p.n}`).join(', ');
  return `<div class="stack" role="img" aria-label="${esc(`${label}: ${desc}`)}">${parts
    .filter((p) => p.n > 0)
    .map((p) => `<span class="seg ${p.key}" style="flex-grow:${p.n}" title="${esc(`${p.label}: ${p.n}`)}"></span>`)
    .join('')}</div>`;
}

function score(label: string, value: number): string {
  const pct = Math.max(0, Math.min(100, value * 10));
  const tone = value <= 3 ? 'bad' : value <= 5 ? 'warn' : value <= 7 ? 'mid' : 'good';
  return `<div class="score"><p><span class="lbl">${esc(label)}</span><span class="val">${value}<span class="of">/10</span></span><span class="band">${esc(band(value))}</span></p><div class="meter tone-${tone}" role="img" aria-label="${esc(`${label} ${value} out of 10`)}"><span style="width:${pct}%"></span></div></div>`;
}

function sevChip(s: Severity): string {
  return `<span class="sev sev-${s.toLowerCase()}"><span class="sw" aria-hidden="true"></span>${s}</span>`;
}

function statusChip(s: FindingStatus): string {
  return `<span class="status st-${s}">${icon(STATUS_ICON[s])}${STATUS_LABEL[s]}</span>`;
}

function locLink(file: string, line: number, link: (file: string, line?: number) => string | null): string {
  const text = `${file}:${line}`;
  const href = link(file, line);
  return href ? `<a href="${esc(href)}"><code>${esc(text)}</code></a>` : `<code>${esc(text)}</code>`;
}

/** Decorative: the text beside it always carries the meaning. */
function icon(name: IconName): string {
  return `<span class="ic ic-${name}" aria-hidden="true"></span>`;
}

function iconCss(mode: 'cdn' | 'inline'): string {
  return (Object.keys(ICONS) as IconName[])
    .map((n) => {
      const url = mode === 'cdn' ? `${ICON_CDN}${n}.svg` : `data:image/svg+xml,${encodeURIComponent(iconSvg(n))}`;
      return `.ic-${n}{--i:url("${url}")}`;
    })
    .join('\n');
}

/** Finding ids are generated by Sentinel, but the anchor is still reduced to a safe charset. */
function anchor(id: string): string {
  return `f-${id.replace(/[^A-Za-z0-9_-]/g, '-')}`;
}

function gateList(ctx: ScanContext): string {
  const gates = ['test', 'lint', 'typecheck', 'audit', 'sast', 'secrets'] as const;
  const on = gates.filter((g) => ctx.ci.workflows.some((w) => w.gates[g]));
  return on.length > 0 ? on.join(', ') : 'none';
}

export function esc(s: unknown): string {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Bold-only markdown, for the bottom-line bullets. Escapes first. */
function mdLite(s: string): string {
  return esc(s).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
}

const CSS = `
:root {
  color-scheme: light dark;
  --bg: #fafafa; --panel: #ffffff; --ink: #18181b; --ink2: #3f3f46; --muted: #62626b; --line: #e4e4e7; --soft: #f4f4f5;
  --accent: #8a0cc0; --link: #7a0bb0;
  --good: #067647; --warn: #9a5b00; --bad: #b42318; --mid: #4d7c0f;
  --st-proof: #7a0bb0; --st-pattern: #c07ae6; --st-plausible: #e7cdf6; --st-refuted: #067647; --st-triaged: #a1a1aa;
  --sev-blocker: #7a1a12; --sev-high: #c0321f; --sev-medium: #e8764f; --sev-low: #f3b9a3; --sev-info: #d4d4d8;
  --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #09090b; --panel: #131316; --ink: #f4f4f5; --ink2: #d4d4d8; --muted: #a1a1aa; --line: #2a2a30; --soft: #1b1b1f;
    --accent: #d08cf5; --link: #d9a2f7;
    --good: #4ade80; --warn: #fbbf24; --bad: #ff8a75; --mid: #a3e635;
    --st-proof: #d08cf5; --st-pattern: #9d4fd0; --st-plausible: #5b2d7c; --st-refuted: #3fb56e; --st-triaged: #52525b;
    --sev-blocker: #ffb4a3; --sev-high: #f0624a; --sev-medium: #b8452f; --sev-low: #6e3226; --sev-info: #3f3f46;
  }
}
:root[data-theme="dark"] {
  --bg: #09090b; --panel: #131316; --ink: #f4f4f5; --ink2: #d4d4d8; --muted: #a1a1aa; --line: #2a2a30; --soft: #1b1b1f;
  --accent: #d08cf5; --link: #d9a2f7;
  --good: #4ade80; --warn: #fbbf24; --bad: #ff8a75; --mid: #a3e635;
  --st-proof: #d08cf5; --st-pattern: #9d4fd0; --st-plausible: #5b2d7c; --st-refuted: #3fb56e; --st-triaged: #52525b;
  --sev-blocker: #ffb4a3; --sev-high: #f0624a; --sev-medium: #b8452f; --sev-low: #6e3226; --sev-info: #3f3f46;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.55 var(--sans); overflow-x: hidden; }
a { color: var(--link); text-underline-offset: 2px; }
a:focus-visible, button:focus-visible, select:focus-visible, summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
code, .mono { font-family: var(--mono); font-size: .9em; overflow-wrap: anywhere; }
.wrap { max-width: 1040px; margin: 0 auto; padding: 0 16px; }
.skip { position: absolute; left: -999px; } .skip:focus { left: 16px; top: 8px; background: var(--panel); padding: 6px 10px; z-index: 2; }
.small { font-size: 12.5px; color: var(--muted); font-weight: 400; }
.ic { display: inline-block; flex: none; width: 1.1em; height: 1.1em; margin-right: .4em; vertical-align: -.2em;
  background-color: currentColor; -webkit-mask: var(--i) center / contain no-repeat; mask: var(--i) center / contain no-repeat; }

.masthead { border-bottom: 1px solid var(--line); background: var(--panel); }
.bar { display: flex; justify-content: space-between; align-items: center; min-height: 48px; gap: 12px; }
.brand, .by { margin: 0; display: flex; align-items: center; font-size: 13px; }
.brand { font-weight: 650; letter-spacing: .01em; }
.by { color: var(--muted); }

.hero { padding: 28px 0 8px; }
.kicker { margin: 0 0 4px; font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .08em; }
h1 { margin: 0 0 14px; font-size: clamp(26px, 4.4vw, 36px); line-height: 1.15; letter-spacing: -.02em; overflow-wrap: anywhere; }
h1 a { color: inherit; text-decoration: none; } h1 a:hover { text-decoration: underline; }
.facts { display: flex; flex-wrap: wrap; gap: 8px 28px; margin: 0; }
.facts div { min-width: 0; }
.facts dt { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }
.facts dd { margin: 2px 0 0; font-size: 14px; display: flex; align-items: center; overflow-wrap: anywhere; }

.verdict { margin: 22px 0 0; padding: 16px 20px; border: 1px solid var(--line); border-left: 4px solid var(--muted); border-radius: 10px; background: var(--panel); }
.verdict h2 { margin: 0 0 8px; font-size: 19px; display: flex; align-items: center; }
.gate-block { border-left-color: var(--bad); } .gate-block h2 { color: var(--bad); }
.gate-pass-with-conditions { border-left-color: var(--warn); } .gate-pass-with-conditions h2 { color: var(--warn); }
.gate-pass { border-left-color: var(--good); } .gate-pass h2 { color: var(--good); }
.verdict ul { margin: 0 0 8px; padding-left: 18px; color: var(--ink2); }
.verdict li { margin-bottom: 4px; }
.verdict .small { margin: 0; }

.toc { display: flex; flex-wrap: wrap; gap: 4px 18px; margin: 18px 0 0; font-size: 13.5px; }
.toc a { text-decoration: none; } .toc a:hover { text-decoration: underline; }

.glance { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; margin: 18px 0; align-items: start; }
.tile { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 16px 18px; min-width: 0; }
.tile h2 { margin: 0 0 12px; font-size: 14px; display: flex; align-items: baseline; gap: 8px; }
.stack { display: flex; gap: 2px; height: 12px; border-radius: 4px; overflow: hidden; background: var(--soft); margin-bottom: 12px; }
.stack .seg { min-width: 4px; }
.legend { list-style: none; margin: 0; padding: 0; display: grid; gap: 6px; }
.legend li { display: grid; grid-template-columns: 12px auto 1fr auto; align-items: center; column-gap: 6px; font-size: 13.5px; }
.legend .ic { margin: 0 2px 0 0; color: var(--muted); }
.legend li:not(:has(.ic)) { grid-template-columns: 12px 1fr auto; }
.legend .n { font-variant-numeric: tabular-nums; font-weight: 650; text-align: right; }
.legend .hint { grid-column: 2 / -1; font-size: 12px; color: var(--muted); margin-top: -3px; }
.sw { display: inline-block; width: 10px; height: 10px; border-radius: 3px; }
.st-proof-confirmed.sw, .seg.st-proof-confirmed { background: var(--st-proof); }
.st-pattern-confirmed.sw, .seg.st-pattern-confirmed { background: var(--st-pattern); }
.st-plausible.sw, .seg.st-plausible { background: var(--st-plausible); }
.st-refuted.sw, .seg.st-refuted { background: var(--st-refuted); }
.st-triaged-out.sw, .seg.st-triaged-out { background: var(--st-triaged); }
.sev-blocker .sw, .sw.sev-blocker, .seg.sev-blocker { background: var(--sev-blocker); }
.sev-high .sw, .sw.sev-high, .seg.sev-high { background: var(--sev-high); }
.sev-medium .sw, .sw.sev-medium, .seg.sev-medium { background: var(--sev-medium); }
.sev-low .sw, .sw.sev-low, .seg.sev-low { background: var(--sev-low); }
.sev-info .sw, .sw.sev-info, .seg.sev-info { background: var(--sev-info); }
.scores .score { margin-bottom: 10px; }
.score p { margin: 0 0 4px; display: flex; align-items: baseline; gap: 8px; font-size: 13.5px; }
.score .lbl { flex: 1; } .score .val { font-size: 20px; font-weight: 700; font-variant-numeric: tabular-nums; }
.score .of { font-size: 12px; color: var(--muted); font-weight: 400; } .score .band { font-size: 12px; color: var(--muted); min-width: 0; }
.meter { height: 6px; border-radius: 3px; background: var(--soft); overflow: hidden; }
.meter span { display: block; height: 100%; border-radius: 3px; background: var(--muted); }
.tone-bad span { background: var(--bad); } .tone-warn span { background: var(--warn); } .tone-mid span { background: var(--mid); } .tone-good span { background: var(--good); }
.share { margin: 8px 0 0; font-size: 13px; color: var(--ink2); }

.panel { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 18px 0; }
h2 { font-size: 18px; letter-spacing: -.01em; }
.panel > h2, .sechead h2, .aside > h2 { margin: 0 0 8px; display: flex; align-items: center; }
.count { margin-left: 8px; font-size: 13px; font-weight: 600; color: var(--muted); border: 1px solid var(--line); border-radius: 999px; padding: 1px 8px; }
.fixlist { margin: 10px 0 0; padding-left: 22px; }
.fixlist li { margin: 0 0 10px; padding-left: 4px; }
.fixlist .t { font-weight: 600; text-decoration: none; color: var(--ink); } .fixlist .t:hover { text-decoration: underline; }
.fixlist .loc { display: block; font-size: 12.5px; color: var(--muted); }
.id { font-family: var(--mono); font-size: 12.5px; color: var(--muted); font-weight: 500; }

.sev, .status { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; font-weight: 600; padding: 2px 8px; margin-right: 6px;
  border: 1px solid var(--line); border-radius: 6px; background: var(--soft); color: var(--ink); white-space: nowrap; vertical-align: 1px; }
.status .ic { margin: 0; }
.status.st-proof-confirmed { color: var(--st-proof); border-color: currentColor; }
.status.st-refuted { color: var(--good); }

#findings { margin-top: 28px; }
.sechead { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 4px 16px; }
.sechead p { margin: 0; }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 18px; margin: 12px 0 4px; padding: 10px 12px; border: 1px solid var(--line); border-radius: 10px; background: var(--panel); }
.toolbar[hidden] { display: none; }
.group { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.group > .ic { color: var(--muted); }
.chip { font: 600 12.5px/1 var(--sans); padding: 7px 10px; border-radius: 6px; border: 1px solid var(--line); background: var(--panel); color: var(--ink); cursor: pointer; }
.chip[aria-pressed="true"] { border-color: var(--accent); color: var(--accent); background: var(--soft); }
.sort { font-size: 13px; color: var(--muted); display: flex; align-items: center; gap: 6px; }
.sort select { font: inherit; color: var(--ink); background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 5px 8px; }
.shown { margin: 0 0 0 auto; font-size: 12.5px; color: var(--muted); }

.finding { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 16px 18px; margin: 12px 0; scroll-margin-top: 12px; }
.finding:target { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
.finding header { margin-bottom: 4px; }
.chips { margin: 0 0 6px; display: flex; flex-wrap: wrap; align-items: center; gap: 6px 0; }
.chips .meta { font-size: 12.5px; color: var(--muted); margin-left: 10px; }
.agentable { display: inline-flex; align-items: center; font-size: 12.5px; color: var(--accent); font-weight: 600; margin-left: 10px; }
.finding h3 { margin: 0 0 4px; font-size: 16.5px; line-height: 1.35; letter-spacing: -.01em; }
.locs { margin: 0; font-size: 13px; color: var(--muted); }
.block { margin-top: 10px; }
.finding h4 { margin: 12px 0 3px; font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
.block h4 { margin-top: 0; }
.finding p { margin: 0 0 6px; }
.finding details { margin-top: 10px; border-top: 1px solid var(--line); padding-top: 8px; }
summary { cursor: pointer; font-weight: 600; font-size: 14px; display: flex; flex-wrap: wrap; align-items: center; gap: 2px 8px; list-style: none; }
summary::-webkit-details-marker { display: none; }
summary::before { content: ""; width: 0; height: 0; border-left: 5px solid var(--muted); border-top: 4px solid transparent; border-bottom: 4px solid transparent; margin-right: 4px; transition: transform .1s; }
details[open] > summary::before { transform: rotate(90deg); }
summary .ic { margin-right: 0; color: var(--muted); }
.finding details > :not(summary) { margin-left: 14px; }
.checks { list-style: none; padding: 0; margin: 8px 0; }
.checks li { border-left: 2px solid var(--line); padding: 2px 0 2px 10px; margin: 0 0 6px; font-size: 13.5px; }
.outcome { font-size: 11.5px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
.chk-pass .outcome { color: var(--ink); }
.proof { border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; margin: 8px 0; background: var(--soft); font-size: 13.5px; }
.proof p { display: block; }
.po { display: grid; grid-template-columns: max-content 1fr; gap: 2px 10px; margin: 6px 0; }
.po dt { color: var(--muted); } .po dd { margin: 0; }
.pv { font: 700 11.5px/1 var(--mono); text-transform: uppercase; }
.pv-vulnerable { color: var(--bad); } .pv-safe { color: var(--good); }
.note { font-size: 13px; color: var(--muted); }
.done li::marker { content: "\\2610  "; }
pre { overflow-x: auto; background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; font: 12px/1.5 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; }
ul { margin: 4px 0 8px; padding-left: 20px; } li { margin: 0 0 3px; }

.aside { margin: 32px 0 0; }
.aside > p { margin: 0 0 8px; max-width: 72ch; }
.finding.dim { background: transparent; border-style: dashed; }
.finding.dim h3 { font-weight: 600; color: var(--ink2); }

#details details { border-top: 1px solid var(--line); padding: 10px 0; }
#details details:first-of-type { border-top: 0; }
#details details > :not(summary) { margin-left: 14px; }
#details h3 { font-size: 14px; margin: 14px 0 4px; }
.signals dt { font-weight: 600; margin-top: 8px; } .signals dd { margin: 2px 0 0; color: var(--ink2); }
.kv { display: grid; grid-template-columns: minmax(110px, 160px) 1fr; gap: 6px 16px; margin: 10px 0; }
.kv dt { color: var(--muted); font-size: 13px; } .kv dd { margin: 0; font-size: 14px; overflow-wrap: anywhere; }
.tablescroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13.5px; margin-top: 8px; }
th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-size: 11.5px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }

.foot { padding: 24px 16px 40px; margin-top: 32px; border-top: 1px solid var(--line); font-size: 12.5px; color: var(--muted); }
.foot p { margin: 0 0 4px; overflow-wrap: anywhere; }

@media (max-width: 560px) {
  .kv { grid-template-columns: 1fr; } .kv dd { margin-bottom: 6px; }
  .chips .meta { flex-basis: 100%; margin: 4px 0 0; }
  .shown { margin-left: 0; }
}
@media print {
  :root { --bg: #fff; --panel: #fff; --soft: #f4f4f5; }
  body { font-size: 11pt; }
  .masthead, .toolbar, .toc, .skip { display: none !important; }
  .finding, .tile, .verdict, .panel { break-inside: avoid; }
  .finding[hidden] { display: block !important; }
  a { color: inherit; }
}
@media (forced-colors: active) {
  .ic { background-color: CanvasText; }
  .seg, .sw { forced-color-adjust: none; }
}
`;

/**
 * Filters, sort and print. Reads only data-* attributes Sentinel wrote from
 * fixed vocabularies, moves existing nodes, and never parses markup.
 */
const JS = `
(function () {
  var bar = document.getElementById('toolbar');
  var box = document.getElementById('cards');
  if (!bar || !box) return;
  bar.hidden = false;
  var cards = Array.prototype.slice.call(box.querySelectorAll('.finding'));
  var shown = document.getElementById('shown');
  var sort = document.getElementById('sort');
  var state = { status: '', severity: '' };
  function apply() {
    var n = 0;
    cards.forEach(function (c) {
      var ok = (!state.status || c.dataset.status === state.status) && (!state.severity || c.dataset.severity === state.severity);
      c.hidden = !ok;
      if (ok) n++;
    });
    shown.textContent = 'Showing ' + n + ' of ' + cards.length;
  }
  function pick(attr, key) {
    bar.querySelectorAll('[' + attr + ']').forEach(function (b) {
      b.addEventListener('click', function () {
        state[key] = b.getAttribute(attr);
        bar.querySelectorAll('[' + attr + ']').forEach(function (o) { o.setAttribute('aria-pressed', o === b ? 'true' : 'false'); });
        apply();
      });
    });
  }
  pick('data-filter-status', 'status');
  pick('data-filter-severity', 'severity');
  var keys = {
    priority: function (c) { return [+c.dataset.priority]; },
    severity: function (c) { return [+c.dataset.sevRank, +c.dataset.priority]; },
    status: function (c) { return [+c.dataset.statusRank, +c.dataset.sevRank]; },
    id: function (c) { return [c.dataset.id]; }
  };
  sort.addEventListener('change', function () {
    var k = keys[sort.value] || keys.priority;
    cards.sort(function (a, b) {
      var x = k(a), y = k(b);
      for (var i = 0; i < x.length; i++) { if (x[i] < y[i]) return -1; if (x[i] > y[i]) return 1; }
      return 0;
    });
    cards.forEach(function (c) { box.appendChild(c); });
  });
  sort.value = 'priority';
  sort.dispatchEvent(new Event('change'));
  apply();
  var reopened = [];
  window.addEventListener('beforeprint', function () {
    document.querySelectorAll('details:not([open])').forEach(function (d) { d.open = true; reopened.push(d); });
  });
  window.addEventListener('afterprint', function () {
    reopened.forEach(function (d) { d.open = false; }); reopened = [];
  });
})();
`;
