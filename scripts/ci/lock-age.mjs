#!/usr/bin/env node
// Lock-age gate (MR-2828). Every package version that a change adds to
// package-lock.json must have been on the npm registry for at least 7 days, so a
// compromised release has a week to be found and pulled before it is installed here.
//
// .npmrc's `min-release-age=7` makes npm >= 11.10 hold that line when it RESOLVES
// versions (npm install, npm update), as birdo-web's does. It does nothing for
// `npm ci`, which installs the lockfile as written, and npm 10 (Node 22's npm, which
// CI runs) does not know the key at all. So CI checks the lockfile itself, before
// `npm ci` runs anything: each name@version the lock has and the base lock does not
// is looked up on the registry, and one published less than 7 days ago, or whose
// publish time cannot be read, fails the step.
//
//   node scripts/ci/lock-age.mjs --base auto           (CI: see autoBase below)
//   node scripts/ci/lock-age.mjs --base origin/main    (any git revision)
//   node scripts/ci/lock-age.mjs --base-file old-lock.json [--lock package-lock.json]
//
// Exit 0: every added version is at least 7 days old. 1: one is younger, or its age
// cannot be read. 2: a usage, git or registry error (it fails closed).
// LOCK_AGE_NOW (an ISO time) and LOCK_AGE_REGISTRY (a URL) exist for the self-test.

import { execFileSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const MIN_DAYS = 7;
export const NPM_REGISTRY = "https://registry.npmjs.org";
const DAY_MS = 24 * 60 * 60 * 1000;

export class GateError extends Error {}

function packagesOf(lock, label) {
  if (lock === null) return {};
  const packages = lock?.packages;
  if (!packages || typeof packages !== "object") {
    throw new GateError(`${label} has no "packages" map (lockfileVersion 2 or 3 is needed)`);
  }
  return packages;
}

// The installed packages of a lock: no root, no workspace folder or link, and no
// bundled dependency (it ships inside its parent's tarball, so the parent's age counts).
function installed(packages) {
  const out = [];
  for (const [path, entry] of Object.entries(packages)) {
    if (!path || !entry || entry.link || entry.inBundle || typeof entry.version !== "string") {
      continue;
    }
    const at = path.lastIndexOf("node_modules/");
    if (at < 0) continue;
    // An npm alias (`"x": "npm:y@1"`) sits at node_modules/x with name "y".
    const name = entry.name ?? path.slice(at + "node_modules/".length);
    out.push({ name, version: entry.version, resolved: entry.resolved, path });
  }
  return out;
}

/** Every name@version in `head` that `base` (null: no base lock) does not have. */
export function addedVersions(base, head) {
  const had = new Set(installed(packagesOf(base, "the base lock")).map(id));
  const added = new Map();
  for (const entry of installed(packagesOf(head, "the lock"))) {
    if (!had.has(id(entry)) && !added.has(id(entry))) added.set(id(entry), entry);
  }
  return [...added.values()].sort((a, b) => (id(a) < id(b) ? -1 : id(a) > id(b) ? 1 : 0));
}

function id(entry) {
  return `${entry.name}@${entry.version}`;
}

async function publishTimes(name, registry, fetchImpl) {
  const url = `${registry}/${name.replace("/", "%2F")}`;
  let last;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      // The full document: the abbreviated one npm installs from has no `time`.
      const res = await fetchImpl(url, {
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(120_000),
      });
      if (res.status === 404) return {};
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const doc = await res.json();
      return doc && typeof doc.time === "object" && doc.time !== null ? doc.time : {};
    } catch (err) {
      last = err;
      if (attempt < 3) await new Promise((done) => setTimeout(done, 1000 * attempt));
    }
  }
  throw new GateError(`could not read ${url}: ${last?.message ?? last}`);
}

/**
 * The age of each added version. status: "ok" (>= minDays), "young", or "unknown"
 * (not from the npm registry, or no publish time there).
 */
export async function checkAges(
  added,
  { now, minDays = MIN_DAYS, registry = NPM_REGISTRY, fetchImpl = globalThis.fetch, workers = 4 },
) {
  const fromNpm = (e) =>
    typeof e.resolved !== "string" || e.resolved.startsWith(`${NPM_REGISTRY}/`);
  const names = [...new Set(added.filter(fromNpm).map((e) => e.name))];
  const times = new Map();
  let next = 0;
  const worker = async () => {
    while (next < names.length) {
      const name = names[next++];
      times.set(name, await publishTimes(name, registry, fetchImpl));
    }
  };
  await Promise.all(Array.from({ length: Math.min(workers, names.length) }, worker));

  return added.map((entry) => {
    if (!fromNpm(entry)) {
      return {
        ...entry,
        status: "unknown",
        why: `resolved from ${entry.resolved}, not ${NPM_REGISTRY}`,
      };
    }
    const published = Date.parse(times.get(entry.name)?.[entry.version] ?? "");
    if (!Number.isFinite(published)) {
      return { ...entry, status: "unknown", why: "the registry has no publish time for it" };
    }
    const ageDays = (now - published) / DAY_MS;
    return {
      ...entry,
      status: ageDays >= minDays ? "ok" : "young",
      published: new Date(published).toISOString(),
      ageDays,
      clears: new Date(published + minDays * DAY_MS).toISOString(),
    };
  });
}

function git(args, cwd) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    maxBuffer: 512 * 1024 * 1024,
    stdio: ["ignore", "pipe", "ignore"],
  });
}

function isCommit(rev, cwd) {
  try {
    git(["rev-parse", "--verify", "--quiet", `${rev}^{commit}`], cwd);
    return true;
  } catch {
    return false;
  }
}

/**
 * The revision to compare with, from the GitHub Actions event:
 * - a pull request: where it branched from its base (the base's own changes were
 *   checked on their way in);
 * - a push: the commit the push moved the branch from;
 * - anything else (a dispatch, a schedule, a tag, a new branch, or a run outside
 *   Actions): the newest first-parent ancestor of HEAD committed at least 7 days
 *   ago. A version its lock already had was published before that commit, so only
 *   what came in since can still be young. null: no such ancestor (every entry
 *   is checked).
 * The checkout needs the history (fetch-depth: 0).
 */
export function autoBase({ env = process.env, now = Date.now(), cwd } = {}) {
  const event = env.GITHUB_EVENT_NAME ?? "";
  let payload = {};
  if (env.GITHUB_EVENT_PATH) payload = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8"));

  if (event === "pull_request" || event === "pull_request_target") {
    const sha = payload.pull_request?.base?.sha;
    if (!sha || !isCommit(sha, cwd)) {
      throw new GateError(
        `the PR base ${sha} is not in this clone (checkout needs fetch-depth: 0)`,
      );
    }
    return { rev: git(["merge-base", sha, "HEAD"], cwd).trim(), why: `the PR's base (${sha})` };
  }
  const before = payload.before;
  if (event === "push" && /^[0-9a-f]{40}$/.test(before ?? "") && !/^0+$/.test(before)) {
    if (isCommit(before, cwd)) return { rev: before, why: "the commit this push moved from" };
  }
  const cutoffMs = now - MIN_DAYS * DAY_MS;
  const cutoff = new Date(cutoffMs).toISOString();
  // Committer times, compared here rather than by git's date parser.
  for (const line of git(["log", "--first-parent", "--format=%H %ct", "HEAD"], cwd).split("\n")) {
    const [rev, seconds] = line.split(" ");
    if (rev && Number(seconds) * 1000 <= cutoffMs) {
      return { rev, why: `HEAD's newest first-parent ancestor from before ${cutoff}` };
    }
  }
  if (git(["rev-parse", "--is-shallow-repository"], cwd).trim() === "true") {
    throw new GateError(`no commit from before ${cutoff} in this shallow clone (fetch-depth: 0)`);
  }
  return { rev: null, why: `no commit from before ${cutoff}: every entry is checked` };
}

function lockAt(rev, lockPath, cwd) {
  if (rev === null) return null;
  if (!isCommit(rev, cwd)) throw new GateError(`${rev} is not a commit in this clone`);
  const spec = `${rev}:./${lockPath.replace(/\\/g, "/").replace(/^\.\//, "")}`;
  try {
    git(["cat-file", "-e", spec], cwd);
  } catch {
    return null; // the base had no lockfile: every entry is new
  }
  return JSON.parse(git(["show", spec], cwd));
}

function parseArgs(argv) {
  const opts = { lock: "package-lock.json" };
  for (let i = 0; i < argv.length; i += 2) {
    const [flag, value] = [argv[i], argv[i + 1]];
    if (value === undefined) throw new GateError(`${flag} needs a value`);
    if (flag === "--base") opts.base = value;
    else if (flag === "--base-file") opts.baseFile = value;
    else if (flag === "--lock") opts.lock = value;
    else throw new GateError(`unknown argument ${flag}`);
  }
  if (!opts.base === !opts.baseFile) {
    throw new GateError("give one of --base <git revision | auto> or --base-file <lock>");
  }
  return opts;
}

export async function main(argv, { env = process.env, log = console.log } = {}) {
  const opts = parseArgs(argv);
  const now = env.LOCK_AGE_NOW ? Date.parse(env.LOCK_AGE_NOW) : Date.now();
  if (!Number.isFinite(now)) throw new GateError("LOCK_AGE_NOW is not a date");
  const registry = (env.LOCK_AGE_REGISTRY || NPM_REGISTRY).replace(/\/+$/, "");

  const head = JSON.parse(readFileSync(opts.lock, "utf8"));
  let base;
  let against;
  if (opts.baseFile) {
    base = JSON.parse(readFileSync(opts.baseFile, "utf8"));
    against = opts.baseFile;
  } else {
    const picked =
      opts.base === "auto" ? autoBase({ env, now }) : { rev: opts.base, why: "--base" };
    base = lockAt(picked.rev, opts.lock, undefined);
    against = picked.rev ? `${picked.rev} (${picked.why})` : picked.why;
  }

  const added = addedVersions(base, head);
  log(`lock-age: ${opts.lock} against ${against}`);
  log(
    `lock-age: ${added.length} added version(s); each must be at least ${MIN_DAYS} days old ` +
      `(now ${new Date(now).toISOString()})`,
  );
  const results = await checkAges(added, { now, registry });
  for (const r of results) {
    if (r.status === "unknown") log(`  UNKNOWN ${id(r)}: ${r.why}`);
    else {
      const tag = r.status === "ok" ? "ok     " : "YOUNG  ";
      const until = r.status === "ok" ? "" : `, clears ${r.clears}`;
      log(`  ${tag} ${id(r)} published ${r.published}, ${r.ageDays.toFixed(2)} days${until}`);
    }
  }
  const young = results.filter((r) => r.status === "young").length;
  const unknown = results.filter((r) => r.status === "unknown").length;
  if (young + unknown > 0) {
    log(
      `lock-age: FAIL: ${young} younger than ${MIN_DAYS} days, ${unknown} of unknown age. ` +
        "Regenerate the lock with npm >= 11.10 (it reads .npmrc's min-release-age), or wait " +
        "until the 'clears' time.",
    );
    return 1;
  }
  log("lock-age: OK");
  return 0;
}

// Run as a script, not imported by the self-test. Real paths on both sides: a
// checkout under a symlink or junction must not skip the gate and exit 0.
function isEntryPoint() {
  if (!process.argv[1]) return false;
  const real = (p) => {
    const r = realpathSync(resolve(p));
    return process.platform === "win32" ? r.toLowerCase() : r;
  };
  return real(process.argv[1]) === real(fileURLToPath(import.meta.url));
}

if (isEntryPoint()) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      console.error(`lock-age: ERROR: ${err instanceof GateError ? err.message : err.stack}`);
      process.exitCode = 2;
    },
  );
}
