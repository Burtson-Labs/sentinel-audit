import type { RuleFileContext } from './types.js';

/**
 * Source-shape predicates shared by the security rules: what kind of module a
 * file is (browser, CLI script), and whether a construct is one of the known
 * benign shapes (an is-main check, a constant template, a configured base URL).
 * Each one exists because a rule reported that shape as a finding on a real scan.
 */

/** Does the template literal opening at `open` (a backtick) close without any `${` interpolation? */
export function constantTemplate(src: string, open: number): boolean {
  if (src[open] !== '`') return false;
  for (let i = open + 1; i < src.length; i += 1) {
    const c = src[i];
    if (c === '\\') {
      i += 1;
      continue;
    }
    if (c === '`') return true;
    if (c === '$' && src[i + 1] === '{') return false;
  }
  return false;
}

/** The running module's own location, in the spellings an is-main check uses. */
const SELF_LOCATION = String.raw`(?:import\.meta\.(?:url|filename|dirname)|fileURLToPath|__filename)`;
const MAIN_MODULE_CHECK = new RegExp(
  String.raw`process\.argv\[1\][^;]{0,160}[!=]==?[^;]{0,160}` + SELF_LOCATION + '|' + SELF_LOCATION + String.raw`[^;]{0,160}[!=]==?[^;]{0,160}process\.argv\[1\]`,
);

/**
 * The statement around `index`, newlines collapsed: an is-main check is often
 * wrapped over two or three lines (`realpathSync(resolve(process.argv[1])) ===`
 * on one, `realpathSync(fileURLToPath(import.meta.url))` on the next), and the
 * line alone shows only half of the comparison.
 */
function statementAround(src: string, index: number): string {
  const before = src.slice(Math.max(0, index - 300), index);
  const startCut = Math.max(before.lastIndexOf(';'), before.lastIndexOf('{'), before.lastIndexOf('}'));
  const after = src.slice(index, index + 300);
  const endCut = after.search(/;|\{|\}/);
  return `${before.slice(startCut + 1)}${endCut === -1 ? after : after.slice(0, endCut)}`.replace(/\s+/g, ' ');
}

/**
 * Is this `resolve(process.argv[1])` an is-main check? Either the statement
 * itself compares argv[1] with the module's own location, or it assigns a
 * variable that the module later compares with it
 * (`const entry = realpathSync(process.argv[1]); if (entry === fileURLToPath(import.meta.url))`).
 */
export function isMainModuleCheck(src: string, index: number): boolean {
  const statement = statementAround(src, index);
  if (MAIN_MODULE_CHECK.test(statement)) return true;
  if (!/process\.argv\[1\]/.test(statement)) return false;
  const assigned = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/.exec(statement)?.[1];
  if (assigned === undefined) return false;
  const name = assigned.replace(/\$/g, '\\$');
  const compared = new RegExp(
    String.raw`\b${name}\b[^;]{0,120}[!=]==?[^;]{0,120}${SELF_LOCATION}|${SELF_LOCATION}[^;]{0,120}[!=]==?[^;]{0,120}\b${name}\b`,
  );
  return compared.test(src.replace(/\s+/g, ' '));
}

/** Names this module imports from the path module (`import { join } from 'node:path'`, `const { resolve } = require('path')`). */
export function namesImportedFromPath(code: string): Set<string> {
  const names = new Set<string>();
  const lists = [
    ...code.matchAll(/import\s*(?:type\s+)?\{([^}]*)\}\s*from\s*['"`](?:node:)?path(?:\/(?:posix|win32))?['"`]/g),
    ...code.matchAll(/(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*['"`](?:node:)?path(?:\/(?:posix|win32))?['"`]/g),
  ];
  for (const m of lists) {
    for (const part of m[1]!.split(',')) {
      // `join as pathJoin` imports `join` under the local name `pathJoin`.
      const local = part.trim().split(/\s+as\s+|\s*:\s*/).pop()?.trim();
      if (local) names.add(local);
    }
  }
  return names;
}

/** A Node CLI: a file under scripts/, tools/ or bin/, or one that starts with a shebang. */
export function isCliScript(path: string, src: string): boolean {
  return /(^|\/)(scripts|tools|bin)\//.test(path) || src.startsWith('#!');
}

/** Imports that only a server-side (Node/Deno/Bun) module has. */
const NODE_SERVER_IMPORT =
  /(?:from\s*|require\s*\(\s*)['"`](?:node:[\w/]+|fs|fs\/promises|http|https|net|child_process|express|fastify|koa|hono|@hono\/[\w-]+|next\/server|@nestjs\/[\w-]+|undici|got|node-fetch|@remix-run\/node|@sveltejs\/kit|h3|elysia)['"`]/;

/**
 * Browser code: a UI framework import or a browser global, and no server-side
 * import. A module with neither signal is left to the rule — it may be a
 * server helper that happens to import nothing.
 */
export function isBrowserModule(ctx: RuleFileContext): boolean {
  const code = ctx.masked.codeAndValues;
  if (NODE_SERVER_IMPORT.test(code)) return false;
  // `+page.server.ts`, `*.server.ts`, route handlers and API directories are server code whatever they import.
  if (/(?:\.server\.[cm]?[jt]sx?$|(^|\/)(?:api|server|routes?\/api)\/)/.test(ctx.file.path)) return false;
  if (/^\s*['"]use server['"]|\bgetServerSideProps\b/m.test(ctx.src)) return false;
  const uiFramework = /(?:from\s*|require\s*\(\s*)['"`](?:react|react-dom|preact|vue|svelte|solid-js)(?:\/[\w-]+)?['"`]/.test(code);
  const browserGlobals = /\b(?:window|document)\s*\.|import\s*\.\s*meta\s*\.\s*env\b/.test(ctx.masked.code);
  return uiFramework || browserGlobals || /\.(?:vue|svelte)$/.test(ctx.file.path);
}

/**
 * Is the destination a configured base URL (`process.env.X` / `import.meta.env.X`,
 * directly or through a variable assigned from one) followed only by a literal
 * path? `fetch(`${baseUrl}/v1/items`)` with `const baseUrl = process.env.API_URL`.
 */
export function configuredDestination(callText: string, maskedCode: string): boolean {
  const ENV = /process\s*\.\s*env|import\s*\.\s*meta\s*\.\s*env|Deno\s*\.\s*env/;
  const call = /\(\s*(`[^`]*`|[\w$.]+(?:\s*\+\s*['"][^'"]*['"])?)/.exec(callText)?.[1];
  if (call === undefined) return false;
  const heads = call.startsWith('`') ? [...call.matchAll(/\$\{([^}]+)\}/g)].map((x) => x[1]!.trim()) : [call.split('+')[0]!.trim()];
  // Only one interpolation, and it must be the leading one: a second `${…}` is
  // a path segment somebody else chose.
  if (heads.length !== 1) return false;
  if (call.startsWith('`') && !/^`\$\{/.test(call)) return false;
  const head = heads[0]!;
  if (ENV.test(head)) return true;
  const root = /^[A-Za-z_$][\w$]*/.exec(head)?.[0];
  if (root === undefined) return false;
  const assigned = new RegExp(`\\b${root.replace(/\$/g, '\\$')}\\s*(?::[^=\\n]{0,80})?=\\s*([^;\\n]{0,200})`).exec(maskedCode)?.[1];
  return assigned !== undefined && ENV.test(assigned);
}
