import { describe, it, expect } from 'vitest';
import { buildSarif } from '../src/report/sarif.js';
import { assessConfidence, band } from '../src/report/confidence.js';
import { buildCoverage } from '../src/report/coverage.js';
import { createHash } from 'node:crypto';
import { renderHtml } from '../src/report/html.js';
import { ICONS } from '../src/report/icons.js';
import { githubBase, sourceLink, verdictLines } from '../src/report/digest.js';
import { renderReport, renderSummary, renderConfidence, renderCoverage } from '../src/report/markdown.js';
import { loadProfile, listProfiles, validateProfile, controlsFor } from '../src/profile.js';
import { matchesFilter, detectTestCommand } from '../src/fix/index.js';
import { analyze } from '../src/analyze.js';
import type { ExternalScannerHit, Finding, ScanContext } from '../src/types.js';
import type { RuleRepoContext } from '../src/rules/types.js';

function ctx(overrides: Partial<ScanContext> = {}): ScanContext {
  return {
    root: '/repo',
    outDir: '/out',
    profileId: 'owasp-asvs',
    recon: {
      root: '/repo',
      repoUrl: 'https://example.org/demo.git',
      branch: 'main',
      commitSha: 'a'.repeat(40),
      commitDate: '2026-01-01T00:00:00Z',
      packageManager: 'pnpm',
      languages: [{ language: 'TypeScript', files: 10, loc: 2000 }],
      totalFiles: 20,
      totalLoc: 3000,
      frameworks: ['React', 'Vite'],
      entrypoints: ['src/main.tsx'],
      sourceFileCount: 10,
      testFileCount: 1,
      testToSourceRatio: 0.1,
      largestFiles: [{ file: 'src/big.ts', loc: 1500 }],
      scripts: { test: 'vitest run' },
      hasTypeScript: true,
      tsStrict: true,
      workflows: ['.github/workflows/ci.yml'],
      dockerfiles: [],
      excluded: ['node_modules'],
    },
    deps: {
      manager: 'pnpm',
      lockfiles: ['pnpm-lock.yaml'],
      total: 50,
      direct: 10,
      dev: 4,
      advisories: [],
      auditAvailable: true,
      auditCommand: 'pnpm audit --json',
      dependencies: [],
      licenseSummary: { MIT: 40 },
      unknownLicenseCount: 0,
    },
    secrets: {
      candidates: [],
      filesScanned: 20,
      externalScanner: { name: 'gitleaks', available: false, findings: 0, note: 'not installed' },
    },
    ci: {
      workflows: [
        {
          file: '.github/workflows/ci.yml',
          name: 'ci',
          triggers: ['pull_request'],
          permissions: null,
          jobs: [],
          gates: { test: true, lint: false, typecheck: false, audit: false, sast: false, secrets: false },
        },
      ],
      hasRequiredStatusCheckHint: true,
      unpinnedActions: [],
      riskyTriggers: [],
    },
    docker: { files: [] },
    hits: [],
    runs: [{ name: 'recon', ok: true, durationMs: 5, note: 'ok', notExamined: ['binary assets'] }],
    llm: { provider: 'none', available: false, note: 'no provider reachable', calls: 0, failures: 0 },
    startedAt: '2026-01-01T00:00:00Z',
    finishedAt: '2026-01-01T00:00:05Z',
    ...overrides,
  };
}

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'SEC-001',
    title: 'Token in web storage',
    type: 'Security',
    severity: 'High',
    suggestedLabels: ['security', 'auth'],
    affectedArea: 'UI',
    evidence: 'src/auth.ts:43 — localStorage.setItem with a credential key',
    whyThisMatters: 'readable by any script in the origin',
    recommendation: 'hold it in memory',
    acceptanceCriteria: ['no credential key in web storage'],
    effortEstimate: 'L',
    dependenciesRelated: [],
    provenance: {
      repoUrl: 'https://example.org/demo.git',
      branch: 'main',
      commitSha: 'a'.repeat(40),
      reviewDate: '2026-01-01',
      tool: 'sentinel-audit',
      toolVersion: '0.1.0',
      profile: 'owasp-asvs',
      llmPass: 'unavailable',
    },
    standardMapping: 'OWASP ASVS: 8.2.1',
    status: 'pattern-confirmed',
    verification: {
      method: 'static-assertion',
      claimType: 'factual',
      performed: true,
      result: 'confirmed',
      state: 'pattern-confirmed',
      class: 'confirmed',
      checks: [{ description: 're-read the line', outcome: 'pass', detail: 'src/auth.ts:43 — localStorage.setItem(...)' }],
      notes: 're-read from disk',
    },
    locations: [{ file: 'src/auth.ts', startLine: 43, excerpt: 'localStorage.setItem(TOKEN_KEY, t)' }],
    standards: { profile: 'owasp-asvs', controls: [{ id: 'ASVS 8.2.1', title: 'no sensitive data in browser storage' }], cwe: [], owasp: ['ASVS 8.2.1'] },
    fixPlan: {
      agentExecutable: false,
      strategy: 'move to an in-memory store',
      files: [{ path: 'src/auth.ts', change: 'use the accessor' }],
      acceptanceTests: [{ path: 'test/auth.test.ts', description: 'no token key written' }],
      risk: 'high',
      estimatedDiffSize: 'moderate',
      notAgentExecutableReason: 'needs a server-side cookie contract',
    },
    source: 'rule',
    ruleId: 'SEC-TOKEN-WEBSTORAGE',
    confidence: 0.9,
    fingerprint: 'abc123',
    ...overrides,
  };
}

describe('profiles', () => {
  it('loads every builtin profile and they all validate', () => {
    for (const id of listProfiles()) {
      const p = loadProfile(id);
      expect(validateProfile(p)).toEqual([]);
      expect(Object.keys(p.controls).length).toBeGreaterThan(10);
    }
  });

  it('maps a rule id to controls', () => {
    const asvs = loadProfile('owasp-asvs');
    expect(controlsFor(asvs, 'SEC-TOKEN-WEBSTORAGE').length).toBeGreaterThan(0);
  });

  it('falls back to the rule family prefix', () => {
    const cwe = loadProfile('cwe-top-25');
    const controls = controlsFor(cwe, 'DEP-ADVISORY-LODASH');
    expect(controls.some((c) => c.id.startsWith('CWE-'))).toBe(true);
  });

  it('returns no controls rather than inventing one', () => {
    expect(controlsFor(loadProfile('owasp-asvs'), 'NOT-A-RULE')).toEqual([]);
  });

  it('rejects a malformed profile', () => {
    expect(validateProfile({ id: 'x' }).length).toBeGreaterThan(0);
  });

  it('errors clearly for an unknown profile id', () => {
    expect(() => loadProfile('does-not-exist')).toThrow(/profile not found/);
  });

  it('the cwe profile supplies real CWE ids for the security rules', () => {
    const cwe = loadProfile('cwe-top-25');
    expect(controlsFor(cwe, 'SEC-XSS-DANGEROUS-HTML')[0]!.id).toBe('CWE-79');
    expect(controlsFor(cwe, 'SEC-CHILD-PROCESS-SHELL')[0]!.id).toBe('CWE-78');
  });
});

describe('buildSarif', () => {
  const sarif = (findings: Finding[]): Record<string, never> =>
    JSON.parse(buildSarif(ctx(), findings, { toolVersion: '0.1.0' }));

  it('emits a valid-shaped 2.1.0 document', () => {
    const doc = sarif([finding()]) as unknown as { version: string; runs: unknown[] };
    expect(doc.version).toBe('2.1.0');
    expect(doc.runs).toHaveLength(1);
  });

  it('maps severity to a SARIF level', () => {
    const doc = sarif([finding({ severity: 'Blocker' }), finding({ id: 'SEC-002', severity: 'Low', ruleId: 'SEC-TARGET-BLANK' })]) as unknown as {
      runs: Array<{ results: Array<{ level: string }> }>;
    };
    expect(doc.runs[0]!.results[0]!.level).toBe('error');
    expect(doc.runs[0]!.results[1]!.level).toBe('note');
  });

  it('suppresses refuted findings instead of dropping them', () => {
    const refuted = finding({
      status: 'refuted',
      severity: 'Info',
      verification: {
        method: 'proof-executed',
        claimType: 'behavioral',
        performed: true,
        result: 'refuted',
        state: 'refuted',
        class: 'refuted',
        checks: [],
        notes: 'the sanitiser neutralised every payload',
      },
    });
    const doc = sarif([refuted]) as unknown as { runs: Array<{ results: Array<{ suppressions?: Array<{ justification: string }> }> }> };
    const result = doc.runs[0]!.results[0]!;
    expect(result.suppressions).toBeDefined();
    expect(result.suppressions![0]!.justification).toMatch(/Refuted/);
  });

  it('suppresses triaged-out findings with the cited reason', () => {
    const triaged = finding({
      status: 'triaged-out',
      verification: { method: 'static-assertion', claimType: 'factual', performed: true, result: 'confirmed', state: 'triaged-out', class: 'triaged-out', checks: [], notes: 'suppressed' },
      triage: { suppressed: true, reason: 'value is an env reference', evidenceCited: 'src/a.ts:1', by: 'heuristic' },
    });
    const doc = sarif([triaged]) as unknown as { runs: Array<{ results: Array<{ suppressions?: Array<{ justification: string }> }> }> };
    expect(doc.runs[0]!.results[0]!.suppressions![0]!.justification).toMatch(/env reference/);
  });

  it('carries the verification record in properties so a consumer can filter on it', () => {
    const doc = sarif([finding()]) as unknown as {
      runs: Array<{ results: Array<{ properties: { sentinel: { status: string; verificationMethod: string } } }> }>;
    };
    const p = doc.runs[0]!.results[0]!.properties.sentinel;
    expect(p.status).toBe('pattern-confirmed');
    expect(p.statusClass).toBe('confirmed');
    expect(p.verificationMethod).toBe('static-assertion');
  });

  it('sets a stable partial fingerprint', () => {
    const doc = sarif([finding()]) as unknown as { runs: Array<{ results: Array<{ partialFingerprints: { sentinelFingerprint: string } }> }> };
    expect(doc.runs[0]!.results[0]!.partialFingerprints.sentinelFingerprint).toBe('abc123');
  });

  it('records version-control provenance', () => {
    const doc = sarif([finding()]) as unknown as { runs: Array<{ versionControlProvenance: Array<{ revisionId: string }> }> };
    expect(doc.runs[0]!.versionControlProvenance[0]!.revisionId).toBe('a'.repeat(40));
  });

  it('declares each rule once even with many results', () => {
    const doc = sarif([finding(), finding({ id: 'SEC-002' }), finding({ id: 'SEC-003' })]) as unknown as {
      runs: Array<{ tool: { driver: { rules: unknown[] } }; results: unknown[] }>;
    };
    expect(doc.runs[0]!.tool.driver.rules).toHaveLength(1);
    expect(doc.runs[0]!.results).toHaveLength(3);
  });
});

describe('assessConfidence', () => {
  const profile = loadProfile('owasp-asvs');

  it('scores a clean repository high', () => {
    const c = assessConfidence(ctx(), [], profile);
    expect(c.overallScore).toBeGreaterThan(8);
    expect(c.gateDecision).toBe('pass');
  });

  it('blocks on a confirmed blocker', () => {
    const blocker = finding({ severity: 'Blocker', status: 'pattern-confirmed' });
    const c = assessConfidence(ctx(), [blocker], profile);
    expect(c.gateDecision).toBe('block');
    expect(c.bottomLine.join(' ')).toMatch(/block/i);
  });

  it('does not block on an unproven blocker, but passes with conditions', () => {
    const unproven = finding({
      severity: 'Blocker',
      status: 'plausible',
      verification: { method: 'code-read', claimType: 'behavioral', performed: false, result: 'plausible', state: 'plausible', class: 'plausible', checks: [], notes: 'reasoned' },
    });
    expect(assessConfidence(ctx(), [unproven], profile).gateDecision).toBe('pass-with-conditions');
  });

  it('saturates: a pile of Medium findings cannot outweigh a verified Blocker', () => {
    const mediums = Array.from({ length: 30 }, (_, i) => finding({ id: `SEC-${100 + i}`, severity: 'Medium' }));
    const blocker = [finding({ severity: 'Blocker' })];
    const mediumScore = assessConfidence(ctx(), mediums, profile).overallScore;
    const blockerScore = assessConfidence(ctx(), blocker, profile).overallScore;
    expect(blockerScore).toBeLessThan(mediumScore);
  });

  it('never leaves the 0..10 range', () => {
    const many = Array.from({ length: 60 }, (_, i) => finding({ id: `SEC-${100 + i}`, severity: 'Blocker' }));
    const c = assessConfidence(ctx(), many, profile);
    expect(c.overallScore).toBeGreaterThanOrEqual(0);
    expect(c.overallScore).toBeLessThanOrEqual(10);
  });

  it('reports the verified share of live findings', () => {
    const findings = [finding(), finding({ id: 'SEC-002', status: 'plausible', verification: { method: 'code-read', claimType: 'behavioral', performed: false, result: 'plausible', state: 'plausible', class: 'plausible', checks: [], notes: 'x' } })];
    const c = assessConfidence(ctx(), findings, profile);
    expect(c.evidenceQuality.confirmed).toBe(1);
    expect(c.evidenceQuality.patternConfirmed).toBe(1);
    expect(c.evidenceQuality.proofConfirmed).toBe(0);
    expect(c.evidenceQuality.plausible).toBe(1);
    expect(c.evidenceQuality.verifiedShare).toBe(0.5);
    // nothing here was proven by execution, and the report must not imply it was
    expect(c.evidenceQuality.provenShare).toBe(0);
  });

  it('credits refutations in the "why not lower" narrative', () => {
    const refuted = finding({
      status: 'refuted',
      severity: 'Info',
      verification: { method: 'proof-executed', claimType: 'behavioral', performed: true, result: 'refuted', state: 'refuted', class: 'refuted', checks: [], notes: 'safe' },
    });
    const c = assessConfidence(ctx(), [refuted], profile);
    expect(c.whyNotLower.join(' ')).toMatch(/refuted/i);
  });

  it('says so when the model pass did not run', () => {
    const c = assessConfidence(ctx(), [finding()], profile);
    expect(c.signals.some((s) => /model-assisted review pass did not run/i.test(s.signal))).toBe(true);
  });

  it('derives likelihood from verification strength', () => {
    const proven = finding({
      status: 'proof-confirmed',
      verification: {
        method: 'proof-executed',
        claimType: 'behavioral',
        performed: true,
        result: 'confirmed',
        state: 'proof-confirmed',
        class: 'confirmed',
        checks: [],
        proof: { path: 'p', command: 'c', exitCode: 0, durationMs: 1, predicted: 'p', observed: 'o', verdict: 'vulnerable', stdoutExcerpt: '', stderrExcerpt: '' },
        notes: '',
      },
    });
    const guessed = finding({ id: 'SEC-002', status: 'plausible', confidence: 0.4, verification: { method: 'code-read', claimType: 'behavioral', performed: false, result: 'plausible', state: 'plausible', class: 'plausible', checks: [], notes: '' } });
    const c = assessConfidence(ctx(), [proven, guessed], profile);
    expect(c.riskMatrix.find((r) => r.id === 'SEC-001')!.likelihood).toBe('High');
    expect(c.riskMatrix.find((r) => r.id === 'SEC-002')!.likelihood).toBe('Low');
  });

  it('band() labels the ranges', () => {
    expect(band(2)).toMatch(/critical/);
    expect(band(5)).toMatch(/concerning/);
    expect(band(7)).toMatch(/acceptable/);
    expect(band(9)).toMatch(/good/);
  });
});

describe('buildCoverage', () => {
  it('marks a missing external scanner as not covered', () => {
    const cov = buildCoverage(ctx(), [finding()]);
    const row = cov.sections[0]!.rows.find((r) => r.item.includes('git history'));
    expect(row!.status).toBe('not-covered');
  });

  it('always lists runtime behaviour as not examined', () => {
    const cov = buildCoverage(ctx(), []);
    expect(cov.notExamined.join(' ')).toMatch(/no application was started/);
  });

  it('propagates each collector\'s own gaps', () => {
    const cov = buildCoverage(ctx(), []);
    expect(cov.notExamined.some((n) => n.includes('binary assets'))).toBe(true);
  });

  it('separates verified findings from inferred ones', () => {
    const inferred = finding({
      id: 'SEC-002',
      status: 'plausible',
      verification: { method: 'code-read', claimType: 'behavioral', performed: false, result: 'plausible', state: 'plausible', class: 'plausible', checks: [], notes: 'reasoned only' },
    });
    const cov = buildCoverage(ctx(), [finding(), inferred]);
    expect(cov.verifiedDirectly.join(' ')).toContain('SEC-001');
    expect(cov.inferredOnly.join(' ')).toContain('SEC-002');
  });

  it('recommends confirming unproven high-severity findings before spending on them', () => {
    const unproven = finding({
      status: 'plausible',
      verification: { method: 'code-read', claimType: 'behavioral', performed: false, result: 'plausible', state: 'plausible', class: 'plausible', checks: [], notes: 'x' },
    });
    const cov = buildCoverage(ctx(), [unproven]);
    expect(cov.recommendedFollowUps.join(' ')).toMatch(/before committing remediation budget/);
  });
});

describe('renderers', () => {
  const profile = loadProfile('owasp-asvs');

  it('markdown report includes the verification block and the status', () => {
    const c = assessConfidence(ctx(), [finding()], profile);
    const md = renderReport(ctx(), [finding()], profile, c);
    expect(md).toContain('PATTERN-CONFIRMED');
    expect(md).toContain('**Verification**');
    expect(md).toContain('static-assertion');
    expect(md).toContain('Fix plan');
  });

  it('markdown report keeps a refuted section rather than hiding it', () => {
    const refuted = finding({
      status: 'refuted',
      severity: 'Info',
      verification: { method: 'proof-executed', claimType: 'behavioral', performed: true, result: 'refuted', state: 'refuted', class: 'refuted', checks: [], notes: 'safe' },
    });
    const c = assessConfidence(ctx(), [refuted], profile);
    const md = renderReport(ctx(), [refuted], profile, c);
    expect(md).toContain('# Refuted');
  });

  it('markdown report shows triaged-out items with their reasons', () => {
    const triaged = finding({
      status: 'triaged-out',
      verification: { method: 'static-assertion', claimType: 'factual', performed: true, result: 'confirmed', state: 'triaged-out', class: 'triaged-out', checks: [], notes: 'suppressed' },
      triage: { suppressed: true, reason: 'value is an env reference', evidenceCited: 'src/a.ts:1', by: 'heuristic' },
    });
    const c = assessConfidence(ctx(), [triaged], profile);
    const md = renderReport(ctx(), [triaged], profile, c);
    expect(md).toContain('# Triaged out');
    expect(md).toContain('env reference');
  });

  it('confidence and coverage documents render', () => {
    const c = assessConfidence(ctx(), [finding()], profile);
    expect(renderConfidence(ctx(), c, profile)).toContain('Overall score');
    expect(renderCoverage(ctx(), buildCoverage(ctx(), [finding()]))).toContain('Explicitly not examined');
  });

  it('html report escapes finding text', () => {
    const nasty = finding({ title: '<script>alert(1)</script>' });
    const c = assessConfidence(ctx(), [nasty], profile);
    const html = renderHtml(ctx(), [nasty], profile, c);
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;');
  });

  it('html report links only https URLs, whatever the repository URL or control URL holds', () => {
    for (const repoUrl of ['javascript:alert(1)', 'data:text/html,<b>x</b>', 'https://evil.example/"onmouseover="x', 'vbscript:msgbox(1)']) {
      const nasty = finding({ standards: { ...finding().standards, controls: [{ id: 'C1', title: 't', url: 'javascript:alert(2)' }] } } as never);
      const c0 = ctx({ recon: { ...ctx().recon, repoUrl } });
      const html = renderHtml(c0, [nasty], profile, assessConfidence(c0, [nasty], profile));
      const hrefs = [...html.matchAll(/href="([^"]*)"/g)].map((m) => m[1]!);
      for (const h of hrefs) expect(h.startsWith('#') || h.startsWith('https://'), h).toBe(true);
      expect(html).not.toMatch(/onmouseover="/);
    }
  });

  it('html report styles both colour schemes', () => {
    const c = assessConfidence(ctx(), [finding()], profile);
    const html = renderHtml(ctx(), [finding()], profile, c);
    expect(html).toContain('prefers-color-scheme: dark');
    expect(html).toContain('data-theme="dark"');
    expect(html).toContain('data-theme="light"');
    expect(html).toContain('@media print');
  });
});

describe('html report', () => {
  const profile = loadProfile('owasp-asvs');
  const proven = finding({
    id: 'SEC-003',
    status: 'proof-confirmed',
    confidence: 0.99,
    verification: {
      ...finding().verification,
      method: 'proof-executed',
      state: 'proof-confirmed',
      proof: {
        path: 'proofs/SEC-003-webstorage.proof.mjs',
        command: 'node proofs/SEC-003-webstorage.proof.mjs',
        exitCode: 0,
        durationMs: 40,
        predicted: 'a credential lands in storage',
        observed: 'it did',
        verdict: 'vulnerable',
        stdoutExcerpt: 'wrote localStorage[token]',
        stderrExcerpt: '',
      },
    },
  });
  const refuted = finding({
    id: 'SEC-004',
    title: 'Raw HTML sink',
    severity: 'Info',
    status: 'refuted',
    verification: { method: 'proof-executed', claimType: 'behavioral', performed: true, result: 'refuted', state: 'refuted', class: 'refuted', checks: [], notes: 'the renderer escaped every payload' },
  });
  const triaged = finding({
    id: 'SECRET-002',
    severity: 'Info',
    status: 'triaged-out',
    verification: { method: 'static-assertion', claimType: 'factual', performed: true, result: 'confirmed', state: 'triaged-out', class: 'triaged-out', checks: [], notes: 'suppressed' },
    triage: { suppressed: true, reason: 'value is an env reference', evidenceCited: 'src/a.ts:1', by: 'heuristic' },
  });
  const low = finding({ id: 'QUA-001', severity: 'Low', title: 'Empty catch', confidence: 0.9 });
  const all = [low, finding(), proven, refuted, triaged];
  const gh = ctx({ recon: { ...ctx().recon, repoUrl: 'https://github.com/acme/widgets.git' } });
  const render = (fs: Finding[] = all, c: ScanContext = gh, icons: 'cdn' | 'inline' = 'cdn'): string =>
    renderHtml(c, fs, profile, assessConfidence(c, fs, profile), { icons, date: '2026-01-02', toolVersion: '9.9.9' });

  it('puts the answer first: verdict, counts, fix-first, then findings, refuted, triaged', () => {
    const html = render();
    const order = ['class="verdict', 'Verification</h2>', 'id="fix-first"', 'id="findings"', 'id="refuted"', 'id="triaged"', 'id="details"'].map((m) => html.indexOf(m));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(html).toContain('Gate: ');
    expect(html).toContain('2026-01-02');
    expect(html).toContain('Sentinel Audit 9.9.9');
  });

  it('counts every verification status and live severities', () => {
    const html = render();
    for (const label of ['Proof-confirmed', 'Pattern-confirmed', 'Plausible', 'Refuted', 'Triaged out']) expect(html).toContain(`<span class="lbl">${label}</span>`);
    // the refuted Info finding is not a live Info finding
    expect(html).toMatch(/<span class="lbl">Info <span class="small">context<\/span><\/span><span class="n">0<\/span>/);
    expect(html).toMatch(/aria-label="Findings by verification status: Proof-confirmed 1, Pattern-confirmed 2, Refuted 1, Triaged out 1"/);
  });

  it('ranks fix-first by severity times verification strength, and leaves out Info', () => {
    const html = render();
    const list = html.slice(html.indexOf('class="fixlist"'), html.indexOf('</ol>'));
    const ids = [...list.matchAll(/<span class="id">([^<]+)<\/span>/g)].map((m) => m[1]);
    expect(ids).toEqual(['SEC-003', 'SEC-001', 'QUA-001']);
  });

  it('keeps refuted and triaged-out findings, de-emphasised, in their own sections', () => {
    const html = render();
    const refutedSection = html.slice(html.indexOf('id="refuted"'), html.indexOf('id="triaged"'));
    expect(refutedSection).toContain('id="f-SEC-004"');
    expect(refutedSection).toContain('finding st-refuted dim');
    expect(refutedSection).toContain('Why it was refuted');
    const triagedSection = html.slice(html.indexOf('id="triaged"'), html.indexOf('id="details"'));
    expect(triagedSection).toContain('value is an env reference');
    const cards = html.slice(html.indexOf('id="cards"'), html.indexOf('id="refuted"'));
    expect(cards).not.toContain('f-SEC-004');
    expect(cards).not.toContain('f-SECRET-002');
  });

  it('collapses the long parts of a finding and shows the proof with how to re-run it', () => {
    const html = render();
    const card = html.slice(html.indexOf('id="f-SEC-003"'), html.indexOf('</article>', html.indexOf('id="f-SEC-003"')));
    expect(card).toContain('What this means');
    expect(card).toMatch(/<details>\s*<summary>.*How it was checked/);
    expect(card).toContain('Fix plan');
    expect(card).toContain('proofs/SEC-003-webstorage.proof.mjs');
    expect(card).toContain('Re-run from the report directory: <code>node proofs/SEC-003-webstorage.proof.mjs</code>');
    expect(card).not.toMatch(/<details open/);
  });

  it('links file:line to GitHub at the scanned commit when the remote is GitHub', () => {
    const html = render();
    expect(html).toContain(`href="https://github.com/acme/widgets/blob/${'a'.repeat(40)}/src/auth.ts#L43"`);
    expect(html).toContain(`href="https://github.com/acme/widgets/commit/${'a'.repeat(40)}"`);
    const plain = render(all, ctx());
    expect(plain).not.toContain('/blob/');
    expect(plain).toContain('<code>src/auth.ts:43</code>');
  });

  it('--html-icons cdn: uses only Burtson icons from icons.burtson.ai, and makes no other request', () => {
    const html = render();
    const urls = [...html.matchAll(/url\("([^"]+)"\)/g)].map((m) => m[1]!);
    expect(urls.length).toBe(Object.keys(ICONS).length);
    for (const u of urls) expect(u).toMatch(/^https:\/\/icons\.burtson\.ai\/svg\/[a-z-]+\.svg$/);
    const used = new Set([...html.matchAll(/class="ic ic-([a-z-]+)"/g)].map((m) => m[1]!));
    for (const name of used) expect(Object.keys(ICONS)).toContain(name);
    expect(html).not.toMatch(/src\s*=\s*["']https?:/i);
    expect(html).not.toMatch(/<link[^>]+href/i);
    expect(html).not.toMatch(/@import/i);
    expect(html).not.toMatch(/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon/);
    expect(html).toContain("img-src https://icons.burtson.ai;");
    // every icon is decorative and sits next to text
    expect(html).not.toMatch(/class="ic [^"]+"(?! aria-hidden="true")/);
  });

  it('by default embeds the icons and makes no network request at all', () => {
    const html = renderHtml(gh, all, profile, assessConfidence(gh, all, profile));
    expect(html).not.toMatch(/url\("https?:/);
    expect(html).toContain('url("data:image/svg+xml,');
    expect(html).toContain("img-src data:;");
    expect(html).toContain('This page makes no network requests.');
    // the only absolute URLs left are ordinary links the reader may follow
    const nonLink = html.replace(/href="https:\/\/github\.com\/[^"]+"/g, '').replace(/https:\/\/github\.com\/acme\/widgets/g, '');
    expect(nonLink).not.toMatch(/https?:\/\/(?!www\.w3\.org\/2000\/svg)/);
  });

  it('pins its one script by hash in a Content-Security-Policy', () => {
    const html = render();
    const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]!);
    expect(scripts).toHaveLength(1);
    const hash = createHash('sha256').update(scripts[0]!).digest('base64');
    expect(html).toContain(`script-src &#39;sha256-${hash}&#39;`);
    expect(html).toContain("default-src &#39;none&#39;");
  });

  it('escapes every value that came from the audited repository or a model', () => {
    const x = '"><img src=x onerror=alert(1)>';
    const hostile = finding({
      id: 'SEC-009',
      title: `t${x}`,
      evidence: `e${x}`,
      whyThisMatters: `w${x}`,
      recommendation: `r${x}`,
      affectedArea: `a${x}`,
      standardMapping: `s${x}`,
      suggestedLabels: [`l${x}`],
      acceptanceCriteria: [`c${x}`],
      notes: [`n${x}`],
      locations: [{ file: `src/${x}.ts`, startLine: 1 }],
      standards: { profile: 'owasp-asvs', controls: [{ id: `ctl${x}`, title: `ct${x}`, url: 'javascript:alert(1)' }], cwe: [], owasp: [] },
      fixPlan: { ...finding().fixPlan, strategy: `st${x}`, files: [{ path: `p${x}`, change: `ch${x}` }] },
      verification: {
        ...finding().verification,
        notes: `vn${x}`,
        checks: [{ description: `d${x}`, outcome: 'pass', detail: `dt${x}` }],
        proof: { path: `pp${x}`, command: `cmd${x}`, exitCode: 0, durationMs: 1, predicted: `pr${x}`, observed: `ob${x}`, verdict: 'vulnerable', sandbox: `sb${x}`, stdoutExcerpt: `so${x}`, stderrExcerpt: '' },
      },
    });
    const evil = ctx({
      root: `/r/${x}`,
      recon: { ...ctx().recon, repoUrl: `https://github.com/acme/w.git${x}`, branch: `b${x}`, commitSha: `c${x}`, frameworks: [`f${x}`] },
      llm: { provider: 'none', available: false, note: `llm${x}`, calls: 0, failures: 0 },
      proofs: { sandbox: 'off', note: `pf${x}` },
    });
    const html = renderHtml(evil, [hostile], profile, assessConfidence(evil, [hostile], profile));
    expect(html).not.toContain('<img');
    // no real tag carries an event handler (escaped text may mention one)
    expect(/<[^>]*\son[a-z]+\s*=/i.exec(html)?.[0]).toBeUndefined();
    expect(html).not.toContain('javascript:');
    expect(html).not.toContain('href="https://github.com/acme/w'); // the malformed remote gets no links
    expect(html).toContain('&quot;&gt;&lt;img src=x onerror=alert(1)&gt;');
  });
});

describe('report digest helpers', () => {
  it('builds GitHub links only from a strictly parsed remote', () => {
    const sha = 'b'.repeat(40);
    expect(githubBase('https://github.com/acme/widgets.git')).toBe('https://github.com/acme/widgets');
    expect(githubBase('git@github.com:acme/widgets.git')).toBe('https://github.com/acme/widgets');
    expect(githubBase('https://gitlab.com/acme/widgets.git')).toBeNull();
    expect(githubBase('https://github.com.evil.example/acme/widgets')).toBeNull();
    expect(githubBase('https://github.com/acme/widgets/../../x')).toBeNull();
    expect(sourceLink('https://github.com/acme/widgets', sha, 'src/a b.ts', 3)).toBe(`https://github.com/acme/widgets/blob/${sha}/src/a%20b.ts#L3`);
    expect(sourceLink('https://github.com/acme/widgets', sha, '../etc/passwd', 3)).toBeNull();
    expect(sourceLink('https://github.com/acme/widgets', 'not-a-sha', 'src/a.ts', 3)).toBeNull();
  });

  it('drops the gate prefix the verdict heading already states', () => {
    expect(verdictLines(['**Gate: block.** 1 blocker', '**Depth:** rules'])).toEqual(['1 blocker', '**Depth:** rules']);
  });
});

describe('markdown digest', () => {
  const profile = loadProfile('owasp-asvs');

  it('REPORT.md opens with the summary: gate, counts, fix-first, before any finding', () => {
    const fs = [finding(), finding({ id: 'QUA-001', severity: 'Low', title: 'Empty catch' })];
    const md = renderReport(ctx(), fs, profile, assessConfidence(ctx(), fs, profile));
    const at = (m: string): number => md.indexOf(m);
    expect(at('**Gate: ')).toBeGreaterThan(0);
    expect(at('| Verification | Count | Meaning |')).toBeGreaterThan(at('**Gate: '));
    expect(at('### Fix first')).toBeGreaterThan(at('| Verification'));
    expect(at('# Findings')).toBeGreaterThan(at('### Fix first'));
    expect(md).toContain('| 1 | **SEC-001** Token in web storage | High | Pattern-confirmed | `src/auth.ts:43` |');
  });

  it('collapses verification, fix plan and standards in <details>, with blank lines GitHub needs', () => {
    const md = renderReport(ctx(), [finding()], profile, assessConfidence(ctx(), [finding()], profile));
    expect(md).toContain('<details><summary>Verification and proof</summary>\n\n');
    expect(md).toContain('<details><summary>Fix plan</summary>\n\n');
    expect(md).toContain('**What this means:** readable by any script in the origin');
  });

  it('SUMMARY.md stands alone for the job summary', () => {
    const sum = renderSummary(ctx(), [finding()], profile, assessConfidence(ctx(), [finding()], profile));
    expect(sum.startsWith('## Sentinel audit: demo')).toBe(true);
    expect(sum).toContain('| Live findings | Blocker | High | Medium | Low | Info |');
    expect(sum).toContain('| by severity | 0 | 1 | 0 | 0 | 0 |');
    expect(sum).toContain('REPORT.html');
    expect(sum.split('\n').length).toBeLessThan(40);
  });
});

describe('fix helpers', () => {
  it('matches ids and prefixes', () => {
    expect(matchesFilter('SEC-001', undefined)).toBe(true);
    expect(matchesFilter('SEC-001', 'SEC-*')).toBe(true);
    expect(matchesFilter('QUA-001', 'SEC-*')).toBe(false);
    expect(matchesFilter('SEC-001', 'SEC-001,QUA-003')).toBe(true);
    expect(matchesFilter('SEC-002', 'SEC-001,QUA-003')).toBe(false);
    expect(matchesFilter('sec-001', 'SEC-001')).toBe(true);
  });

  it('returns null when the repository has no test command', () => {
    expect(detectTestCommand('/definitely/not/a/repo')).toBeNull();
  });
});

describe('report sections that make it actionable', () => {
  const profile = loadProfile('owasp-asvs');

  it('lists merge blockers with the finding\'s own acceptance criteria as sub-items', () => {
    const blocker = finding({ severity: 'Blocker', status: 'pattern-confirmed' });
    const md = renderReport(ctx(), [blocker], profile, assessConfidence(ctx(), [blocker], profile));
    expect(md).toContain('# Merge blockers');
    expect(md).toContain('- [ ] **SEC-001**');
    expect(md).toContain('  - [ ] no credential key in web storage');
  });

  it('says so plainly when there are no blockers, and names the unproven highs', () => {
    const unproven = finding({
      severity: 'High',
      status: 'plausible',
      verification: { method: 'code-read', claimType: 'behavioral', performed: false, result: 'plausible', state: 'plausible', class: 'plausible', checks: [], notes: 'x' },
    });
    const md = renderReport(ctx(), [unproven], profile, assessConfidence(ctx(), [unproven], profile));
    expect(md).toMatch(/# Merge blockers\n\nNone\./);
    expect(md).toContain('Confirm them before treating them as blockers');
  });

  it('keeps a debt register separate from security findings', () => {
    const debtItem = finding({ id: 'TD-001', type: 'Tech Debt', severity: 'Low', title: 'Oversized modules', ruleId: 'QUA-FILE-SIZE' });
    const md = renderReport(ctx(), [finding(), debtItem], profile, assessConfidence(ctx(), [finding(), debtItem], profile));
    expect(md).toContain('# Technical debt register');
    expect(md).toContain('TD-001');
  });

  it('recommends the missing gates in order and names the ones already present', () => {
    const md = renderReport(ctx(), [finding()], profile, assessConfidence(ctx(), [finding()], profile));
    expect(md).toContain('# Recommended quality gates');
    expect(md).toContain('Already enforced on a PR-triggered workflow: test');
    expect(md).toContain('**audit**');
    expect(md).toContain('sentinel init-workflow');
  });
});

describe('agent permission mode', () => {
  it('defaults to read-only and only sentinel fix asks for write', async () => {
    const { readFileSync } = await import('node:fs');
    const client = readFileSync(new URL('../src/llm/client.ts', import.meta.url), 'utf8');
    const fix = readFileSync(new URL('../src/fix/index.ts', import.meta.url), 'utf8');
    const passes = readFileSync(new URL('../src/llm/passes.ts', import.meta.url), 'utf8');

    // read-only is the fallthrough, so a new call site cannot get write access
    // by forgetting to pass a mode.
    expect(client).toMatch(/return \{ BANDIT_PERMISSION_MODE: 'plan'/);
    expect(fix).toMatch(/mode: 'write'/);
    expect(passes).not.toMatch(/mode: 'write'/);
  });
});

describe('fix commit hygiene', () => {
  it('never stages agent runtime state or installed dependencies', async () => {
    const { readFileSync } = await import('node:fs');
    const src = readFileSync(new URL('../src/fix/index.ts', import.meta.url), 'utf8');
    for (const p of ['.bandit', '.claude', 'node_modules', '.sentinel']) {
      expect(src, `${p} must be excluded from fix commits`).toContain(`'${p}'`);
    }
    // staging must go through the exclusion helper, not a bare `git add -A`
    expect(src).toContain('stageFix(repo)');
    expect(src).not.toMatch(/git\(repo, \['add', '-A'\]\)/);
  });

  it('forbids the agent from editing package.json or dependencies', async () => {
    const { readFileSync } = await import('node:fs');
    const src = readFileSync(new URL('../src/fix/index.ts', import.meta.url), 'utf8');
    expect(src).toMatch(/Do not modify CI configuration, lockfiles, version numbers, or package\.json/);
    expect(src).toMatch(/Do not install or remove dependencies/);
  });
});

/**
 * Regression suite for a report that contradicted itself: the relayed gitleaks
 * count was hardcoded to High with no triage and no path awareness, so the same
 * test fixture appeared as Info under SEC-SECRET-IN-TEST and High under
 * SEC-SECRET-HISTORY — two severities for one value, in one document.
 */
describe('SEC-SECRET-HISTORY triage', () => {
  const repo = (): RuleRepoContext => ({ root: '/repo', files: [], texts: new Map(), masked: new Map(), isTest: () => false });

  function historyFindings(hits: ExternalScannerHit[], overrides: Partial<ScanContext['secrets']['externalScanner']> = {}): Finding[] {
    const scanCtx = ctx({
      secrets: {
        candidates: [],
        filesScanned: 20,
        externalScanner: {
          name: 'gitleaks',
          available: true,
          findings: hits.length,
          note: 'gitleaks detect reported findings',
          hits,
          hitsParsed: true,
          ...overrides,
        },
      },
    });
    const { findings } = analyze(scanCtx, repo(), {
      profile: loadProfile('owasp-asvs'),
      proofDir: '/tmp/sentinel-test-proofs',
      proofsEnabled: false,
      toolVersion: '0.1.0',
    });
    return findings.filter((f) => f.ruleId === 'SEC-SECRET-HISTORY');
  }

  const hit = (over: Partial<ExternalScannerHit>): ExternalScannerHit => ({
    file: 'src/config.ts',
    line: 12,
    ruleId: 'gitleaks:generic-api-key',
    description: 'Generic API Key',
    masked: 'abcd…wxyz',
    entropy: 4.2,
    inTestPath: false,
    likelyFalsePositive: false,
    falsePositiveReason: '',
    ...over,
  });

  it('keeps High for a hit that survives triage', () => {
    const [f] = historyFindings([hit({})]);
    expect(f).toBeDefined();
    expect(f!.severity).toBe('High');
    // and it cites the file gitleaks named, not ".git"
    expect(f!.locations[0]!.file).toBe('src/config.ts');
    expect(f!.locations[0]!.startLine).toBe(12);
  });

  it('triages out a report whose hits are all dismissed, despite the Secret severity floor', () => {
    const [f] = historyFindings([
      hit({ file: 'README.md', likelyFalsePositive: true, falsePositiveReason: 'value "app.auth.token" is a dotted identifier — a config name, not a credential' }),
      hit({ file: 'docs/setup.md', likelyFalsePositive: true, falsePositiveReason: 'value contains a placeholder word' }),
    ]);
    expect(f).toBeDefined();
    expect(f!.severity).toBe('Info');
    expect(f!.status).toBe('triaged-out');
    expect(f!.title).toMatch(/triaged out as non-credentials/);
  });

  it('reports hits that only exist in test paths at Info, like every other credential finding', () => {
    const [f] = historyFindings([hit({ file: 'test/fixtures/keys.ts', inTestPath: true })]);
    expect(f).toBeDefined();
    expect(f!.severity).toBe('Info');
    expect(f!.title).toMatch(/in test code only/);
  });

  it('keeps High when one live hit accompanies dismissed and test-path ones', () => {
    const [f] = historyFindings([
      hit({ file: 'test/fixtures/keys.ts', inTestPath: true }),
      hit({ file: 'README.md', likelyFalsePositive: true, falsePositiveReason: 'placeholder' }),
      hit({ file: 'src/server.ts', line: 7 }),
    ]);
    expect(f!.severity).toBe('High');
    expect(f!.title).toMatch(/1 of 3/);
    // the evidence leads with the surviving hit, not the noise
    expect(f!.evidence).toContain('src/server.ts:7');
  });

  it('stays High when the scanner output could not be parsed, rather than assuming it is clean', () => {
    const [f] = historyFindings([], { findings: 3, hitsParsed: false });
    expect(f!.severity).toBe('High');
    expect(f!.notes?.join(' ')).toMatch(/could not be parsed/);
  });
});
