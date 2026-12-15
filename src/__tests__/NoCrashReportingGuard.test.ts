/**
 * 1.4.57: the app sends no crash or error reports. The service it sent them
 * to is gone with its library, its address and its key, and must not come
 * back unnoticed: with a dependency, a restored workflow, an old branch.
 *
 * Read here: both manifests and both lockfiles, the Rust and the interface
 * sources, the capabilities, the app's configuration, the workflows and the
 * scripts. Not the papers (docs/, *.md): a change to those alone does not run
 * this test in CI, so it would turn red on somebody else's change.
 *
 * The service's name is put together below, so that this file is no hit.
 *
 * Run: npx vitest run src/__tests__/NoCrashReportingGuard.test.ts
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

function repoRoot(): string {
  let dir = process.cwd();
  for (let i = 0; i < 6; i++) {
    if (existsSync(resolve(dir, 'src-tauri/Cargo.toml')) && existsSync(resolve(dir, 'package.json'))) return dir;
    dir = resolve(dir, '..');
  }
  throw new Error('repo root (package.json + src-tauri/Cargo.toml) not found');
}

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (!name.endsWith('.md')) out.push(p);
  }
  return out;
}

const ROOT = repoRoot();
const rel = (p: string) => relative(ROOT, p).replace(/\\/g, '/');

const LOWER = ['sen', 'try'].join('');
const TITLE = LOWER[0].toUpperCase() + LOWER.slice(1);
/**
 * The three ways the name is written: the packages and the address, prose, and
 * the key's name. Case matters: `AddressEntry` and `isEntryPoint` hold the
 * same letters.
 */
const SERVICE = new RegExp([LOWER, TITLE, LOWER.toUpperCase()].join('|'));

const FILES = [
  'package.json',
  'package-lock.json',
  'index.html',
  'src-tauri/Cargo.toml',
  'src-tauri/Cargo.lock',
  'src-tauri/build.rs',
  'src-tauri/deny.toml',
  'src-tauri/tauri.conf.json',
].map((p) => resolve(ROOT, p));
const TREES = ['src', 'src-tauri/src', 'src-tauri/tests', 'src-tauri/capabilities', 'scripts', '.github'].flatMap((d) =>
  walk(resolve(ROOT, d)),
);

// Read once, at load (as ShellPluginGuard does): the per-test timeout should
// measure the checks, not the disk.
const text = new Map<string, string>([...FILES, ...TREES].map((f) => [rel(f), readFileSync(f, 'utf8')]));

function hits(re: RegExp): string[] {
  const out: string[] = [];
  for (const [file, body] of text) {
    if (!re.test(body)) continue;
    body.split('\n').forEach((line, i) => {
      if (re.test(line)) out.push(`${file}:${i + 1}: ${line.trim().slice(0, 160)}`);
    });
  }
  return out;
}

describe('the crash-report service is not coming back', () => {
  it('the walk sees the files it is meant to (a guard over nothing passes)', () => {
    for (const file of [
      'src-tauri/Cargo.lock',
      'package-lock.json',
      'src-tauri/src/main.rs',
      'src-tauri/src/vpn/doh.rs',
      'src-tauri/capabilities/default.json',
      'src/components/ConsentScreen.tsx',
      '.github/workflows/release.yml',
    ]) {
      expect(text.get(file)?.length ?? 0, file).toBeGreaterThan(100);
    }
  });

  it('it knows the package, the address and the key, and not the Windows calls that look like it', () => {
    for (const back of [
      `name = "${LOWER}-core"`,
      `"@${LOWER}/react": "^10.0.0"`,
      `https://key@o1.ingest.de.${LOWER}.io/1`,
      `${LOWER.toUpperCase()}_DSN: \${{ secrets.X }}`,
      `// ${TITLE} is told about it`,
    ]) {
      expect(back, back).toMatch(SERVICE);
    }
    expect('CreateUnicastIpAddressEntry(&row); isEntryPoint()').not.toMatch(SERVICE);
  });

  it('no manifest, lockfile, source, workflow or script names it', () => {
    expect(hits(SERVICE)).toEqual([]);
  });
});
