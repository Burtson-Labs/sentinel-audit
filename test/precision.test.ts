import { describe, it, expect } from 'vitest';
import { maskSource } from '../src/util/lex.js';
import { ruleById } from '../src/rules/index.js';
import { isLoopbackOrReserved } from '../src/util/hosts.js';
import { isTestOrFixturePath } from '../src/util/testpaths.js';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyseDockerfile } from '../src/collectors/docker.js';
import { collectRecon } from '../src/collectors/recon.js';
import { summariseWorkflow } from '../src/collectors/ci.js';
import { analyze, candidatesFromCi, repoOwnerFromUrl } from '../src/analyze.js';
import { validateFindings } from '../src/schema.js';
import { loadProfile } from '../src/profile.js';
import type { RuleFileContext, RuleRepoContext } from '../src/rules/types.js';
import type { RuleHit, ScanContext, Severity } from '../src/types.js';

/**
 * Regression tests for false positives reported from real scans (2026-11-28).
 * Each block pairs the misfiring snippet with a positive control that must keep
 * firing, so a fix cannot pass by switching the rule off.
 */

function fileCtx(path: string, src: string, isTest = false): RuleFileContext {
  const file = { path, absolute: `/repo/${path}`, bytes: src.length, ext: `.${path.split('.').pop()}`, binary: false };
  return { file, src, masked: maskSource(src), isTest, root: '/repo' };
}

const scan = (id: string, path: string, src: string): RuleHit[] => ruleById(id)!.scan!(fileCtx(path, src));
const severity = (id: string, hits: RuleHit[]): Severity => {
  const rule = ruleById(id)!;
  return rule.severityFor ? rule.severityFor(hits) : rule.severity;
};

describe('SEC-EVAL does not read Playwright $eval as eval', () => {
  it('skips page.$eval, page.$$eval and .evaluate', () => {
    const src = "export async function t(page) {\n  await page.$eval('h1', (el) => el.textContent);\n  await page.$$eval('li', (els) => els.length);\n  await page.evaluate(() => 1);\n}\n";
    expect(scan('SEC-EVAL', 'src/e2e-helpers.ts', src)).toEqual([]);
  });

  it('still reports bare eval and window.eval', () => {
    const hits = scan('SEC-EVAL', 'src/run.ts', 'export const run = (code: string) => eval(code);\nexport const run2 = (code: string) => window.eval(code);\n');
    expect(hits.map((h) => h.line)).toEqual([1, 2]);
  });
});

describe('SEC-PATH-TRAVERSAL precision', () => {
  it('does not read a Promise executor resolve() as path.resolve', () => {
    const src = "export function read(input: string) {\n  return new Promise((resolve, reject) => {\n    parse(input, (err, out) => (err ? reject(err) : resolve({ input, out })));\n  });\n}\n";
    expect(scan('SEC-PATH-TRAVERSAL', 'src/parse.ts', src)).toEqual([]);
  });

  it('still reports a bare resolve() imported from node:path', () => {
    const src = "import { resolve } from 'node:path';\nexport const target = (root: string, filename: string) => resolve(root, filename);\n";
    const hits = scan('SEC-PATH-TRAVERSAL', 'src/files.ts', src);
    expect(hits.length).toBe(1);
    expect(severity('SEC-PATH-TRAVERSAL', hits)).toBe('High');
  });

  it('does not report a realpathSync(process.argv[1]) is-main check, even across lines', () => {
    const wrapped = [
      "import { realpathSync } from 'node:fs';",
      "import { resolve } from 'node:path';",
      "import { fileURLToPath } from 'node:url';",
      'const isMain =',
      '  process.argv[1] !== undefined &&',
      '  realpathSync(resolve(process.argv[1])) ===',
      '    realpathSync(fileURLToPath(import.meta.url));',
      'if (isMain) main();',
      '',
    ].join('\n');
    expect(scan('SEC-PATH-TRAVERSAL', 'src/cli.ts', wrapped)).toEqual([]);
    const viaVariable = [
      "import { resolve } from 'node:path';",
      "import { fileURLToPath } from 'node:url';",
      'const entry = resolve(process.argv[1]);',
      'if (entry === fileURLToPath(import.meta.url)) main();',
      '',
    ].join('\n');
    expect(scan('SEC-PATH-TRAVERSAL', 'src/cli.ts', viaVariable)).toEqual([]);
  });

  it('reports a site with a containment check nearby at Low', () => {
    const src = [
      "import path from 'node:path';",
      'export function open(root: string, filePath: string) {',
      '  const full = path.resolve(root, filePath);',
      "  if (!full.startsWith(root + path.sep)) throw new Error('outside');",
      '  return full;',
      '}',
      '',
    ].join('\n');
    const hits = scan('SEC-PATH-TRAVERSAL', 'src/files.ts', src);
    expect(hits.length).toBe(1);
    expect(hits[0]!.meta?.confinedNearby).toBe(true);
    expect(severity('SEC-PATH-TRAVERSAL', hits)).toBe('Low');
  });

  it('reports process.argv in a CLI script as operator input at Low, but keeps the hit', () => {
    const src = "#!/usr/bin/env node\nimport { resolve } from 'node:path';\nimport { readFileSync } from 'node:fs';\nconst file = resolve(process.argv[2]);\nreadFileSync(file);\n";
    for (const path of ['scripts/read.mjs', 'src/read.mjs']) {
      const hits = scan('SEC-PATH-TRAVERSAL', path, src);
      expect(hits.length).toBe(1);
      expect(hits[0]!.message).toMatch(/operator input/);
      expect(severity('SEC-PATH-TRAVERSAL', hits)).toBe('Low');
    }
    // The same construct in a server module is not operator input.
    const server = "import { resolve } from 'node:path';\nexport const f = (req) => resolve('/data', req.query.name);\n";
    expect(severity('SEC-PATH-TRAVERSAL', scan('SEC-PATH-TRAVERSAL', 'src/server.ts', server))).toBe('High');
  });
});

describe('SEC-TIMING-UNSAFE-COMPARE precision', () => {
  const rule = 'SEC-TIMING-UNSAFE-COMPARE';

  it('does not report a memo check against the same field on a cache object', () => {
    const src = "import { createHmac } from 'node:crypto';\nexport function useSigned(token: string) {\n  if (token !== cache.token) cache = { token, value: compute(token) };\n  return cache.value;\n}\n";
    expect(scan(rule, 'src/useSigned.ts', src)).toEqual([]);
  });

  it('does not report React state staleness through optional chaining', () => {
    const src = "import { useState } from 'react';\nexport function useSession(token: string) {\n  const [old, setOld] = useState(null);\n  if (old?.token === token) return old;\n  return null;\n}\n";
    expect(scan(rule, 'src/useSession.ts', src)).toEqual([]);
  });

  it('does not report pagination cursor comparisons', () => {
    const src = "import { createHmac } from 'node:crypto';\nexport function more(cursor: { token: string }, lastToken: string, pageToken: string, nextToken: string) {\n  if (cursor.token === lastToken) return false;\n  return pageToken !== nextToken;\n}\n";
    expect(scan(rule, 'src/paging.ts', src)).toEqual([]);
  });

  it('does not report a token split from a line of text', () => {
    const src = "export function find(line: string, keyword: string) {\n  const words = line.split(' ');\n  for (let i = 0; i < words.length; i++) {\n    const token: string = words[i];\n    if (token === keyword) return true;\n  }\n  for (const piece of line.split(',')) {\n    const lastToken: string = piece.trim();\n    if (lastToken === keyword) return true;\n  }\n  return false;\n}\n";
    expect(scan(rule, 'src/docs.ts', src)).toEqual([]);
  });

  it('reports a comparison in a React module at Low as a browser UI comparison', () => {
    const src = "import { useMemo } from 'react';\nexport function Badge({ apiKey, savedKey }: { apiKey: string; savedKey: string }) {\n  const same = apiKey === savedKey;\n  return same;\n}\n";
    const hits = scan(rule, 'src/Badge.tsx', src);
    expect(hits.length).toBe(1);
    expect(hits[0]!.message).toMatch(/browser UI comparison/);
    expect(severity(rule, hits)).toBe('Low');
  });

  it('still reports a supplied value against process.env.API_KEY at High', () => {
    const hits = scan(rule, 'src/auth.ts', "export function check(provided: string) {\n  if (provided !== process.env.API_KEY) throw new Error('no');\n}\n");
    expect(hits.length).toBe(1);
    expect(severity(rule, hits)).toBe('High');
    // An API-key check written against a config field of the same name still fires.
    const sameName = scan(rule, 'src/auth.ts', "export function check(req) {\n  const apiKey = req.headers['x-api-key'];\n  if (apiKey !== config.apiKey) throw new Error('no');\n}\n");
    expect(sameName.length).toBe(1);
  });
});

describe('SEC-SSRF-FETCH is a server-side class', () => {
  const rule = 'SEC-SSRF-FETCH';

  it('does not fire in browser code', () => {
    const src = "import { useEffect } from 'react';\nexport function Load({ url }: { url: string }) {\n  useEffect(() => { fetch(url).then((r) => r.json()); }, [url]);\n  return null;\n}\n";
    expect(scan(rule, 'src/Load.tsx', src)).toEqual([]);
    const globals = "export function go(endpoint: string) {\n  return fetch(`${endpoint}/x`, { headers: { a: document.title } });\n}\n";
    expect(scan(rule, 'src/client.ts', globals)).toEqual([]);
  });

  it('does not fire for a configured base URL plus a literal path', () => {
    const src = "import express from 'express';\nconst baseUrl = process.env.API_URL ?? 'http://localhost:3000';\nexport async function items() {\n  return fetch(`${baseUrl}/v1/items`);\n}\n";
    expect(scan(rule, 'src/upstream.ts', src)).toEqual([]);
  });

  it('reports a CLI aimed by its --api flag at Low', () => {
    const src = "import { parseArgs } from 'node:util';\nconst { values } = parseArgs({ options: { api: { type: 'string' } } });\nconst baseUrl = values.api;\nawait fetch(`${baseUrl}/health`);\n";
    const hits = scan(rule, 'scripts/smoke-check.mjs', src);
    expect(hits.length).toBe(1);
    expect(severity(rule, hits)).toBe('Low');
  });

  it('still reports a server handler fetching a request-supplied URL', () => {
    const src = "import express from 'express';\nconst app = express();\napp.get('/proxy', async (req, res) => {\n  const r = await fetch(req.query.url);\n  res.send(await r.text());\n});\n";
    const hits = scan(rule, 'src/server.ts', src);
    expect(hits.length).toBe(1);
    expect(severity(rule, hits)).toBe('Medium');
  });
});

describe('SEC-XSS-DANGEROUS-HTML precision', () => {
  const rule = 'SEC-XSS-DANGEROUS-HTML';

  it('treats a multi-line template literal with no interpolation as a constant', () => {
    expect(scan(rule, 'src/a.ts', 'el.innerHTML = `\n  <div class="x">hi</div>\n`;\n')).toEqual([]);
  });

  it('reports JSON-LD with escaped < at Low', () => {
    const src = "export const Ld = ({ data }) => (\n  <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: JSON.stringify(data).replace(/</g, '\\\\u003c') }} />\n);\n";
    const hits = scan(rule, 'src/Ld.tsx', src);
    expect(hits.length).toBe(1);
    expect(hits[0]!.meta?.jsonLdEscaped).toBe(true);
    expect(severity(rule, hits)).toBe('Low');
  });

  it('still reports an interpolated template literal at High', () => {
    const hits = scan(rule, 'src/a.ts', 'el.innerHTML = `\n  <div>${name}</div>\n`;\n');
    expect(hits.length).toBe(1);
    expect(severity(rule, hits)).toBe('High');
  });
});

describe('SEC-SIGNATURE-VERIFY-DISCARDED precision', () => {
  const rule = 'SEC-SIGNATURE-VERIFY-DISCARDED';

  it('does not report a bare call to a verifier this module declares to throw', () => {
    const src = [
      'class Release {',
      '  async verify(sig: string): Promise<void> {',
      '    const ok = await check(sig);',
      "    if (!ok) throw new Error('bad signature');",
      '  }',
      '  async run(sig: string) {',
      '    await this.verify(sig);',
      '  }',
      '}',
      '',
    ].join('\n');
    expect(scan(rule, 'src/release.ts', src)).toEqual([]);
  });

  it('does not report a gpg --verify wrapper whose exit status is checked', () => {
    const src = [
      "import { spawnSync } from 'node:child_process';",
      'function verifySignature(file: string): void {',
      "  const res = spawnSync('gpg', ['--batch', '--verify', `${file}.asc`, file], { encoding: 'utf8' });",
      '  if (res.status !== 0) {',
      '    throw new Error(`gpg --verify failed for ${file}`);',
      '  }',
      '}',
      'verifySignature(artifact);',
      '',
    ].join('\n');
    expect(scan(rule, 'scripts/release.ts', src)).toEqual([]);
  });

  it('still reports a discarded crypto.verify and a boolean-returning local verify', () => {
    const discarded = scan(rule, 'src/v.ts', "import crypto from 'node:crypto';\nexport function f(d, k, s) {\n  crypto.verify('sha256', d, k, s);\n  return true;\n}\n");
    expect(discarded.length).toBe(1);
    const boolLocal = scan(rule, 'src/v.ts', 'function verify(s) {\n  if (!s) throw new Error();\n  return check(s);\n}\nverify(sig);\n');
    expect(boolLocal.length).toBe(1);
    expect(severity(rule, boolLocal)).toBe('Blocker');
  });
});

describe('SEC-TOKEN-WEBSTORAGE precision', () => {
  it('skips a literal flag written under a token-shaped key', () => {
    const src = "localStorage.setItem('x-token-banner-dismissed', '1');\nsessionStorage.setItem('refresh-token-seen', 'true');\nlocalStorage.setItem(TOKEN_FLAG, '0');\n";
    expect(scan('SEC-TOKEN-WEBSTORAGE', 'src/banner.ts', src)).toEqual([]);
  });

  it('still reports a real token write', () => {
    expect(scan('SEC-TOKEN-WEBSTORAGE', 'src/auth.ts', "localStorage.setItem('access_token', res.token);\n").length).toBe(1);
  });

  it('treats smoke, bench and eval harness paths as test paths, but not scripts/', () => {
    expect(isTestOrFixturePath('smoke/login.ts')).toBe(true);
    expect(isTestOrFixturePath('apps/web/bench/auth.ts')).toBe(true);
    expect(isTestOrFixturePath('src/__bench__/x.ts')).toBe(true);
    expect(isTestOrFixturePath('src/__eval__/x.ts')).toBe(true);
    expect(isTestOrFixturePath('src/login.smoke.ts')).toBe(true);
    expect(isTestOrFixturePath('scripts/deploy.ts')).toBe(false);
    expect(isTestOrFixturePath('src/smokescreen.ts')).toBe(false);
  });
});

describe('SEC-POSTMESSAGE-ORIGIN credits source identity', () => {
  it('does not fire when event.source is compared with the frame window', () => {
    const src = "window.addEventListener('message', (e) => {\n  if (e.source !== iframe.contentWindow) return;\n  handle(e.data);\n});\n";
    expect(scan('SEC-POSTMESSAGE-ORIGIN', 'src/frame.ts', src)).toEqual([]);
  });

  it('still fires when only a payload field named source is checked', () => {
    const src = "window.addEventListener('message', (e) => {\n  if (e.data.source !== 'my-app') return;\n  handle(e.data);\n});\n";
    expect(scan('SEC-POSTMESSAGE-ORIGIN', 'src/frame.ts', src).length).toBe(1);
  });
});

describe('SEC-UNAUTH-HANDLER capability-token routes', () => {
  it('reports a token route that looks the token up at Medium', () => {
    const src = "app.get('/invite/:token', async (req, res) => {\n  const invite = await invites.get(req.params.token);\n  if (!invite || invite.expiresAt < Date.now()) return res.status(410).end();\n  res.json(invite);\n});\n";
    const hits = scan('SEC-UNAUTH-HANDLER', 'src/server.ts', src);
    expect(hits.length).toBe(1);
    expect(hits[0]!.message).toMatch(/capability-token route/);
    expect(severity('SEC-UNAUTH-HANDLER', hits)).toBe('Medium');
  });

  it('keeps an ordinary unauthenticated route at Blocker', () => {
    const hits = scan('SEC-UNAUTH-HANDLER', 'src/server.ts', "app.post('/users/:id', async (req, res) => {\n  await db.users.update(req.params.id, req.body);\n  res.end();\n});\n");
    expect(severity('SEC-UNAUTH-HANDLER', hits)).toBe('Blocker');
  });
});

describe('SEC-HTTP-ENDPOINT cluster-internal hosts', () => {
  it('treats .svc, .svc.cluster.local, .internal, .localdomain and .local as loopback-equivalent', () => {
    for (const host of ['api.prod.svc', 'api.prod.svc.cluster.local', 'db.internal', 'nas.localdomain', 'printer.local']) {
      expect(isLoopbackOrReserved(host), host).toBe(true);
    }
    expect(scan('SEC-HTTP-ENDPOINT', 'src/c.ts', "export const u = 'http://auth-api.auth.svc:8080/token';\n")).toEqual([]);
    expect(scan('SEC-HTTP-ENDPOINT', 'src/c.ts', "export const u = 'http://api.example-corp.io/token';\n").length).toBe(1);
  });
});

describe('Dockerfile parsing', () => {
  it('skips FROM flags and resolves an ARG-declared digest-pinned base', () => {
    const file = analyseDockerfile(
      'Dockerfile',
      'ARG BASE=node:22-alpine@sha256:' + 'a'.repeat(64) + '\nFROM --platform=$BUILDPLATFORM ${BASE} AS build\nFROM --platform=$TARGETPLATFORM node:22@sha256:' + 'b'.repeat(64) + '\nUSER node\n',
    );
    expect(file.baseImages.map((b) => b.pinned)).toEqual([true, true]);
    expect(file.baseImages[0]!.image).toContain('node:22-alpine@sha256:');
  });

  it('does not treat Dockerfile.dockerignore as a Dockerfile', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sentinel-dockerignore-'));
    try {
      writeFileSync(join(dir, 'Dockerfile'), 'FROM node:22\n');
      writeFileSync(join(dir, 'Dockerfile.dockerignore'), 'node_modules\n');
      writeFileSync(join(dir, 'Dockerfile.prod'), 'FROM node:22\n');
      expect(collectRecon(dir).recon.dockerfiles).toEqual(['Dockerfile', 'Dockerfile.prod']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('still reports an unpinned ARG base as unpinned', () => {
    const file = analyseDockerfile('Dockerfile', 'ARG BASE=node:22\nFROM ${BASE}\n');
    expect(file.baseImages[0]!.pinned).toBe(false);
  });
});

describe('CI gates and reusable workflows', () => {
  it('recognises the extra test, lint and audit commands', () => {
    const wf = `name: ci
on: [pull_request]
jobs:
  b:
    steps:
      - run: node --test test/
      - run: dotnet format --verify-no-changes
      - run: pip-audit -r requirements.txt
`;
    const g = summariseWorkflow('.github/workflows/ci.yml', wf).gates;
    expect([g.test, g.lint, g.audit]).toEqual([true, true, true]);
    for (const cmd of ['cargo clippy -- -D warnings', 'cargo deny check', 'ruff check .', 'dotnet build -warnaserror']) {
      expect(summariseWorkflow('w.yml', `on: [push]\njobs:\n  a:\n    steps:\n      - run: ${cmd}\n`).gates.lint, cmd).toBe(true);
    }
    for (const cmd of ['cargo audit', 'dotnet list package --vulnerable', 'pnpm audit --audit-level=high', 'osv-scanner -r .']) {
      expect(summariseWorkflow('w.yml', `on: [push]\njobs:\n  a:\n    steps:\n      - run: ${cmd}\n`).gates.audit, cmd).toBe(true);
    }
  });

  it('records remote reusable workflows and reports missing gates at Low with a note', () => {
    const wf = `name: ci
on: [pull_request]
jobs:
  security:
    uses: some-org/workflows/.github/workflows/security.yml@v1
  build:
    steps:
      - run: pnpm test
`;
    const summary = summariseWorkflow('.github/workflows/ci.yml', wf);
    expect(summary.reusable).toEqual(['some-org/workflows/.github/workflows/security.yml@v1']);
    const ctx = {
      ci: { workflows: [summary], hasRequiredStatusCheckHint: true, unpinnedActions: [], riskyTriggers: [] },
      recon: { languages: [], hasTypeScript: false, sourceFileCount: 3, repoUrl: 'https://github.com/acme/app' },
    } as unknown as ScanContext;
    const gate = candidatesFromCi(ctx).find((c) => c.ruleId === 'CI-NO-SECURITY-GATE')!;
    expect(gate.severity).toBe('Low');
    expect(gate.evidence).toMatch(/reusable workflow\(s\) that were not examined: some-org\/workflows/);
  });

  it('does not claim "gates: none" for a workflow that only calls reusable workflows', () => {
    const summary = summariseWorkflow('.github/workflows/ci.yml', 'on: [pull_request]\njobs:\n  all:\n    uses: acme/ci/.github/workflows/node.yml@main\n');
    const ctx = {
      ci: { workflows: [summary], hasRequiredStatusCheckHint: true, unpinnedActions: [], riskyTriggers: [] },
      recon: { languages: [], hasTypeScript: false, sourceFileCount: 3 },
    } as unknown as ScanContext;
    const gate = candidatesFromCi(ctx).find((c) => c.ruleId === 'CI-NO-SECURITY-GATE')!;
    expect(gate.evidence).not.toMatch(/gates: none\)/);
    expect(gate.evidence).toMatch(/calls reusable workflow\(s\) acme\/ci/);
  });

  it('still reports missing security gates at Medium when nothing is unexamined', () => {
    const summary = summariseWorkflow('.github/workflows/ci.yml', 'on: [pull_request]\njobs:\n  b:\n    steps:\n      - run: pnpm test\n');
    const ctx = {
      ci: { workflows: [summary], hasRequiredStatusCheckHint: true, unpinnedActions: [], riskyTriggers: [] },
      recon: { languages: [], hasTypeScript: false, sourceFileCount: 3 },
    } as unknown as ScanContext;
    expect(candidatesFromCi(ctx).find((c) => c.ruleId === 'CI-NO-SECURITY-GATE')!.severity).toBe('Medium');
  });

  it('lists first-party action references separately and does not count them as third-party', () => {
    expect(repoOwnerFromUrl('git@github.com:Burtson-Labs/sentinel-audit.git')).toBe('Burtson-Labs');
    expect(repoOwnerFromUrl('https://github.com/acme/app')).toBe('acme');
    const ctx = {
      ci: {
        workflows: [],
        hasRequiredStatusCheckHint: true,
        unpinnedActions: [
          { file: '.github/workflows/ci.yml', uses: 'acme/shared-actions/setup@v2', line: 9 },
          { file: '.github/workflows/ci.yml', uses: 'actions/checkout@v4', line: 7 },
        ],
        riskyTriggers: [],
      },
      recon: { languages: [], hasTypeScript: false, sourceFileCount: 0 },
    } as unknown as ScanContext;
    const pinned = candidatesFromCi(ctx, 'acme').find((c) => c.ruleId === 'CI-UNPINNED-ACTION')!;
    expect(pinned.severity).toBe('Low');
    expect(pinned.evidence).toMatch(/first-party \(acme, reported at Low\): .*acme\/shared-actions\/setup@v2/);
    // Without an owner the same reference is third-party.
    expect(candidatesFromCi(ctx).find((c) => c.ruleId === 'CI-UNPINNED-ACTION')!.severity).toBe('Medium');
  });
});

describe('rule findings expose every ranked site', () => {
  it('lists up to 20 locations with a siteCount while the evidence keeps its cap', () => {
    const hits: RuleHit[] = Array.from({ length: 25 }, (_, i) => ({
      ruleId: 'SEC-EVAL',
      file: `src/f${i}.ts`,
      line: i + 1,
      excerpt: 'eval(x)',
      message: 'dynamic evaluation construct: eval(',
      meta: { inTest: false },
    }));
    const ctx = {
      root: '/nonexistent',
      outDir: '/nonexistent',
      profileId: 'owasp-asvs',
      hits,
      runs: [],
      startedAt: new Date().toISOString(),
      recon: { repoUrl: 'https://github.com/acme/app', branch: 'main', commitSha: 'abc', languages: [], hasTypeScript: false, sourceFileCount: 25, root: '/nonexistent' },
      deps: { advisories: [], auditAvailable: true, auditCommand: 'pnpm audit', dependencies: [] },
      secrets: { candidates: [], filesScanned: 0, externalScanner: { name: 'none', available: false, findings: 0, note: 'not run' } },
      ci: { workflows: [], hasRequiredStatusCheckHint: false, unpinnedActions: [], riskyTriggers: [] },
      docker: { files: [] },
      llm: { provider: 'none', available: false, note: 'disabled', calls: 0, failures: 0 },
    } as unknown as ScanContext;
    const repo: RuleRepoContext = { root: '/nonexistent', files: [], texts: new Map(), masked: new Map(), isTest: () => false };
    const { findings } = analyze(ctx, repo, { profile: loadProfile('owasp-asvs'), proofDir: '/nonexistent', proofsEnabled: false, toolVersion: 'test' });
    const f = findings.find((x) => x.ruleId === 'SEC-EVAL')!;
    expect(f.locations.length).toBe(20);
    expect(f.siteCount).toBe(25);
    expect(f.evidence).toMatch(/\(\+19 further site\(s\)\)$/);
    expect(validateFindings([f]).filter((i) => i.severity === 'error' && i.path.startsWith('locations'))).toEqual([]);
  });
});
