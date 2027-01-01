#!/usr/bin/env node
// Crate-age gate (MR-3047). Every crate version that a change adds to src-tauri/Cargo.lock
// must have been on crates.io for at least 7 days, the rule lock-age.mjs holds for npm, so
// a compromised release has a week to be found and yanked before it is built here.
// Dependabot's cooldown covers only Dependabot's own PRs; a `cargo update` or a new
// dependency in anyone else's PR is checked only here.
//
//   node scripts/ci/crate-age.mjs --base auto            (CI: lock-age.mjs's autoBase)
//   node scripts/ci/crate-age.mjs --base origin/main     (any git revision)
//   node scripts/ci/crate-age.mjs --base-file old.lock [--lock src-tauri/Cargo.lock]
//
// Added: every [[package]] of the lock whose name, version, source and checksum the base
// lock does not have together. Each is looked up on crates.io's API, one request at a
// time and at least a second apart, retries too (crates.io's crawler policy), and is
//   ok       published at least 7 days ago, with crates.io's checksum, not yanked;
//   YOUNG    published less than 7 days ago (an exception can let it in, see below);
//   YANKED   yanked on crates.io;
//   UNKNOWN  not from crates.io (a git or other registry source, or a path dependency that
//            is not a workspace member), no checksum in the lock, a checksum that is not
//            crates.io's, or crates.io has no such version.
// A workspace member of src-tauri/Cargo.toml (the app itself) has no source and is not
// looked up.
//
// Exit 0: every added version is ok, or YOUNG and let in. 1: one is not, or an exception
// fails (see age-exceptions.mjs). 2: a usage, file or git error, or crates.io kept failing
// (3 tries, each with a timeout, Retry-After honoured): it fails closed.
// For each added entry it prints name@version, status, publish time and age, and nothing
// else from the lock.
// Exceptions: src-tauri/.crate-age-exceptions.json, beside the lock; key fields name and
// version, advisory RUSTSEC, GHSA or CVE. See age-exceptions.mjs.
// CRATE_AGE_NOW (an ISO time) and CRATE_AGE_API (a URL) exist for the self-test. In
// GitHub Actions, where a workflow could set them, the gate refuses to run with one.

import { execFileSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import { dirname, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { GateError, MIN_DAYS, autoBase } from "./lock-age.mjs";
import { RUST_ADVISORY, judgeExceptions, readExceptions } from "./age-exceptions.mjs";

export const CRATES_IO_API = "https://crates.io/api/v1";
// The two ways a lock names crates.io: the git index, and the sparse index.
export const CRATES_IO_SOURCES = new Set([
  "registry+https://github.com/rust-lang/crates.io-index",
  "sparse+https://index.crates.io/",
]);
// crates.io asks API clients for a User-Agent that identifies them: it names this check.
export const USER_AGENT = "crate-age-check/1.0";
export const EXCEPTIONS = ".crate-age-exceptions.json";
const DAY_MS = 24 * 60 * 60 * 1000;
const TRIES = 3;
const TIMEOUT_MS = 30_000;
const SPACING_MS = 1_000;
const MAX_WAIT_MS = 60_000;

// A crate name and a semver version, as crates.io allows them. Anything else is not
// looked up, and fails as UNKNOWN.
const NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const VERSION = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/;
const CHECKSUM = /^[0-9a-f]{64}$/;
// What a lock entry has, besides its dependencies.
const FIELDS = ["name", "version", "source", "checksum"];

// An error's kind, never its message (it can quote a URL or the text around an error).
function kind(err) {
  const cause = err?.cause;
  const code = [err?.code, cause?.code, cause?.errors?.[0]?.code].find(
    (c) => typeof c === "string",
  );
  const name = cause?.name ? `${err?.name}/${cause.name}` : err?.name;
  return String(code ?? name ?? "error").replace(/[^\w./-]/g, "?");
}

// A name or version from the lock as printed: plain characters only, so a crafted entry
// cannot start a log line of its own (e.g. a workflow command).
function printable(text) {
  return String(text).replace(/[^\w@/.+-]/g, "?");
}

const id = (e) => `${e.name}@${e.version}`;
const shown = (e) => `${printable(e.name)}@${printable(e.version)}`;
// The identity of a lock entry: all four, so a changed source or checksum is new.
const keyOf = (e) => [e.name, e.version, e.source ?? "", e.checksum ?? ""].join("\0");

// One TOML basic string as Cargo writes it: no escapes (a lock has none).
function tomlString(raw, where) {
  const m = /^"([^"\\]*)"$/.exec(raw);
  if (!m) throw new GateError(`${where}: not a plain quoted string`);
  return m[1];
}

/**
 * The [[package]] entries of a Cargo.lock (version 3 or 4) as { name, version, source,
 * checksum }; source and checksum are undefined when the entry has none. A lock in another
 * format, a line Cargo does not write, or an entry without a name or version, is a GateError.
 */
export function parseCargoLock(text, label) {
  const packages = [];
  let lockVersion = null;
  let current = null; // the [[package]] being read
  let section = "top"; // top, package, or unused ([[patch.unused]]: not built, not read)
  let inArray = false;
  const lines = text.split("\n");
  for (const [i, rawLine] of lines.entries()) {
    const line = rawLine.replace(/\r$/, "");
    const where = `${label} line ${i + 1}`;
    if (inArray) {
      // Only what Cargo writes: a missed end of the list would hide the entries behind it.
      if (/^\s*\]\s*$/.test(line)) inArray = false;
      else if (!/^\s*"[^"\\]*",\s*$/.test(line)) throw new GateError(`${where}: not a list item`);
      continue;
    }
    if (line.trim() === "" || /^\s*#/.test(line)) continue;
    if (line === "[[package]]") {
      current = {};
      packages.push(current);
      section = "package";
      continue;
    }
    if (line === "[[patch.unused]]") {
      section = "unused";
      continue;
    }
    // [metadata] holds the checksums of a version 1 lock, which this gate does not read.
    if (line === "[metadata]") throw new GateError(`${label} is a version 1 lock (run cargo update -w)`);
    // Any other table, `[[package]] # x` too, is refused: its entry would not be checked.
    const m = /^([a-z]+) = (.*)$/.exec(line);
    if (!m) throw new GateError(`${where}: not a table or a key = value line as Cargo writes it`);
    const [, key, value] = m;
    if (section === "top") {
      if (key !== "version") throw new GateError(`${where}: "${key}" before the first entry`);
      lockVersion = value;
      continue;
    }
    if (key === "dependencies" && value === "[") {
      inArray = true;
      continue;
    }
    if (!FIELDS.includes(key)) throw new GateError(`${where}: "${key}" is not a field of an entry`);
    const field = tomlString(value, where);
    if (section === "unused") continue;
    if (Object.hasOwn(current, key)) throw new GateError(`${where}: a second "${key}"`);
    current[key] = field;
  }
  if (inArray) throw new GateError(`${label}: a list is not closed`);
  if (lockVersion !== "3" && lockVersion !== "4") {
    throw new GateError(`${label} is not a version 3 or 4 Cargo.lock`);
  }
  for (const [i, p] of packages.entries()) {
    if (typeof p.name !== "string" || typeof p.version !== "string") {
      throw new GateError(`${label} package ${i + 1} has no name or no version`);
    }
  }
  return packages;
}

/** Every entry of `head` whose name, version, source and checksum `base` (null: none) lacks. */
export function addedCrates(base, head) {
  const had = new Set((base ?? []).map(keyOf));
  const added = new Map();
  for (const entry of head) {
    const key = keyOf(entry);
    if (!had.has(key) && !added.has(key)) added.set(key, entry);
  }
  const order = (e) => `${id(e)}\0${e.source ?? ""}\0${e.checksum ?? ""}`;
  return [...added.values()].sort((a, b) => (order(a) < order(b) ? -1 : order(a) > order(b) ? 1 : 0));
}

/**
 * The package names of the workspace in `manifest` (src-tauri/Cargo.toml): its [package]
 * name, and that of every [workspace] member listed by its path. A member given by a glob
 * is a GateError. Only these may appear in the lock without a source.
 */
export function workspaceMembers(manifest, read = (p) => readFileSync(p, "utf8")) {
  const names = new Set();
  const tables = tablesOf(read(manifest), manifest);
  if (tables.package?.name) names.add(tables.package.name);
  for (const member of tables.workspace?.members ?? []) {
    if (/[*?[\]]/.test(member)) throw new GateError(`${manifest}: a workspace member by glob`);
    const child = tablesOf(read(join(dirname(manifest), member, "Cargo.toml")), `member ${member}`);
    if (!child.package?.name) throw new GateError(`workspace member ${member} has no package name`);
    names.add(child.package.name);
  }
  return names;
}

// [package] name and [workspace] members of a Cargo.toml, and nothing else of it.
function tablesOf(text, label) {
  const out = {};
  let table = null;
  let members = null; // the members list being read
  for (const rawLine of text.split("\n")) {
    const line = rawLine.replace(/\r$/, "").replace(/\s+#.*$/, "");
    if (members) {
      for (const m of line.matchAll(/"([^"\\]*)"/g)) members.push(m[1]);
      if (line.includes("]")) members = null;
      continue;
    }
    // A table, or an array of tables ([[bin]], [[test]]...), whose `name` is not the package's.
    const header = /^\s*(\[\[?)\s*([^\]]+?)\s*\]\]?\s*$/.exec(line);
    if (header) {
      table = header[1] === "[[" ? null : header[2];
      continue;
    }
    if (table === "package") {
      const m = /^name\s*=\s*"([^"\\]*)"\s*$/.exec(line);
      if (m) (out.package ??= {}).name = m[1];
    } else if (table === "workspace") {
      const m = /^members\s*=\s*\[(.*)$/.exec(line);
      if (m) {
        const list = ((out.workspace ??= {}).members = []);
        for (const q of m[1].matchAll(/"([^"\\]*)"/g)) list.push(q[1]);
        if (!m[1].includes("]")) members = list;
      }
    }
  }
  if (members) throw new GateError(`${label}: the workspace members list is not closed`);
  return out;
}

// Why an entry cannot be looked up on crates.io, or null if it can.
function undatable(entry) {
  if (entry.source === undefined) return "a path dependency that is not a workspace member";
  if (!CRATES_IO_SOURCES.has(entry.source)) return "not from crates.io";
  if (!NAME.test(entry.name) || !VERSION.test(entry.version)) {
    return "not a crates.io name and version";
  }
  if (entry.checksum === undefined) return "the lock gives it no checksum";
  if (!CHECKSUM.test(entry.checksum)) return "the lock's checksum is not a sha256";
  return null;
}

// Milliseconds a Retry-After header asks for (seconds, or an HTTP date), or null.
function retryAfter(res, now) {
  const value = res.headers?.get?.("retry-after");
  if (!value) return null;
  if (/^\d+$/.test(value.trim())) return Number(value.trim()) * 1000;
  const at = Date.parse(value);
  return Number.isFinite(at) ? Math.max(0, at - now()) : null;
}

const realSleep = (ms) => new Promise((done) => setTimeout(done, ms));

// To await before each request: it ends at least a second after it last ended.
function pacer({ sleep, clock }) {
  let last = null;
  return async () => {
    const gap = last === null ? 0 : SPACING_MS - (clock() - last);
    if (gap > 0) await sleep(gap);
    last = clock();
  };
}

/**
 * crates.io's record of one version: { missing: true }, or { created_at, checksum, yanked }.
 * A network error, a timeout, a 429 or a 5xx is tried again (3 tries in all), after what
 * Retry-After asks (at most 60 s) or 2 s, then 4 s; anything else, or the third failure,
 * is a GateError naming the crate only.
 */
export async function lookUp(entry, { api, fetchImpl, sleep, now, pace }) {
  const url = `${api}/crates/${encodeURIComponent(entry.name)}/${encodeURIComponent(entry.version)}`;
  let reason;
  for (let attempt = 1; attempt <= TRIES; attempt++) {
    let wait = null;
    await pace();
    try {
      const res = await fetchImpl(url, {
        headers: { "user-agent": USER_AGENT, accept: "application/json" },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (res.status === 404) return { missing: true };
      if (res.ok) {
        let doc;
        try {
          doc = await res.json();
        } catch {
          throw new GateError(`crates.io's answer for ${shown(entry)} is not valid JSON`);
        }
        const v = doc?.version;
        if (!v || typeof v !== "object") {
          throw new GateError(`crates.io's answer for ${shown(entry)} has no version record`);
        }
        return {
          crate: v.crate,
          num: v.num,
          created_at: v.created_at,
          checksum: v.checksum,
          yanked: v.yanked,
        };
      }
      reason = `HTTP ${Number(res.status)}`;
      if (res.status !== 429 && res.status < 500) break;
      wait = retryAfter(res, now);
    } catch (err) {
      if (err instanceof GateError) throw err;
      reason = kind(err);
    }
    if (attempt < TRIES) await sleep(Math.min(wait ?? 2000 * attempt, MAX_WAIT_MS));
  }
  throw new GateError(`could not read ${shown(entry)} from crates.io (${reason})`);
}

/**
 * The result for each added entry: status "member" (not looked up), "ok", "young",
 * "yanked" or "unknown" (with why). Only datable entries are looked up, one at a time,
 * each request starting at least a second after the one before. Two calls that share one
 * `pace` hold that between them too.
 */
export async function checkCrates(
  added,
  {
    members,
    now,
    minDays = MIN_DAYS,
    api = CRATES_IO_API,
    fetchImpl = globalThis.fetch,
    sleep = realSleep,
    clock = Date.now,
    pace = pacer({ sleep, clock }),
  },
) {
  const results = [];
  for (const entry of added) {
    if (entry.source === undefined && members.has(entry.name)) {
      results.push({ ...entry, status: "member" });
      continue;
    }
    const why = undatable(entry);
    if (why !== null) {
      results.push({ ...entry, status: "unknown", why });
      continue;
    }
    const record = await lookUp(entry, { api, fetchImpl, sleep, now: clock, pace });
    results.push(judge(entry, record, { now, minDays }));
  }
  return results;
}

function judge(entry, record, { now, minDays }) {
  if (record.missing) return { ...entry, status: "unknown", why: "crates.io has no such version" };
  if (record.crate !== undefined && record.crate !== entry.name) {
    return { ...entry, status: "unknown", why: "crates.io answered for another crate" };
  }
  if (record.num !== entry.version) {
    return { ...entry, status: "unknown", why: "crates.io answered for another version" };
  }
  if (record.yanked !== false) {
    return record.yanked === true
      ? { ...entry, status: "yanked" }
      : { ...entry, status: "unknown", why: "crates.io does not say whether it is yanked" };
  }
  if (typeof record.checksum !== "string" || record.checksum.toLowerCase() !== entry.checksum) {
    return { ...entry, status: "unknown", why: "the lock's checksum is not crates.io's" };
  }
  const published = Date.parse(typeof record.created_at === "string" ? record.created_at : "");
  if (!Number.isFinite(published)) {
    return { ...entry, status: "unknown", why: "crates.io gives no publish time" };
  }
  const ageDays = (now - published) / DAY_MS;
  return {
    ...entry,
    status: ageDays >= minDays ? "ok" : "young",
    published: new Date(published).toISOString(),
    ageDays,
    clears: new Date(published + minDays * DAY_MS).toISOString(),
  };
}

function git(args, cwd) {
  try {
    return execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      maxBuffer: 512 * 1024 * 1024,
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch (err) {
    throw new GateError(`git ${args[0]} failed (${err?.status ?? kind(err)})`);
  }
}

function lockAt(rev, lockPath, cwd) {
  if (rev === null) return null;
  try {
    git(["rev-parse", "--verify", "--quiet", `${rev}^{commit}`], cwd);
  } catch {
    throw new GateError(`${rev} is not a commit in this clone`);
  }
  const spec = `${rev}:./${posix.normalize(lockPath.replace(/\\/g, "/")).replace(/^\.\//, "")}`;
  try {
    git(["cat-file", "-e", spec], cwd);
  } catch {
    return null; // the base had no lock: every entry is new
  }
  return parseCargoLock(git(["show", spec], cwd), `the lock at ${rev}`);
}

function readText(file, label) {
  try {
    return readFileSync(file, "utf8");
  } catch (err) {
    throw new GateError(`could not read ${label} (${kind(err)})`);
  }
}

function parseArgs(argv) {
  const opts = { lock: "src-tauri/Cargo.lock" };
  for (let i = 0; i < argv.length; i += 2) {
    const [flag, value] = [argv[i], argv[i + 1]];
    if (value === undefined) throw new GateError(`${flag} needs a value`);
    if (flag === "--base") opts.base = value;
    else if (flag === "--base-file") opts.baseFile = value;
    else if (flag === "--lock") opts.lock = value;
    else throw new GateError(`unknown argument ${flag}`);
  }
  if (!opts.base === !opts.baseFile) {
    throw new GateError("give one of --base <git revision | auto> or --base-file <Cargo.lock>");
  }
  return opts;
}

export async function main(
  argv,
  { env = process.env, log = console.log, fetchImpl, sleep = realSleep, clock = Date.now } = {},
) {
  const opts = parseArgs(argv);
  if (env.GITHUB_ACTIONS === "true" && (env.CRATE_AGE_NOW || env.CRATE_AGE_API)) {
    throw new GateError("a CRATE_AGE_* variable is set: it is refused in GitHub Actions");
  }
  const now = env.CRATE_AGE_NOW ? Date.parse(env.CRATE_AGE_NOW) : Date.now();
  if (!Number.isFinite(now)) throw new GateError("CRATE_AGE_NOW is not a date");
  const api = (env.CRATE_AGE_API || CRATES_IO_API).replace(/\/+$/, "");

  const head = parseCargoLock(readText(opts.lock, `the lock ${opts.lock}`), `the lock ${opts.lock}`);
  const members = workspaceMembers(join(dirname(opts.lock), "Cargo.toml"), (p) =>
    readText(p, "the workspace's Cargo.toml"),
  );
  const exceptions = readExceptions(join(dirname(opts.lock), EXCEPTIONS), {
    label: EXCEPTIONS,
    keys: {
      name: [(v) => NAME.test(v), "a crate name"],
      version: [(v) => VERSION.test(v), "one exact version"],
    },
    advisory: RUST_ADVISORY,
    advisoryWhat: "a RUSTSEC, GHSA or CVE id: exceptions are for security fixes only",
    keyOf: id,
  });

  let base;
  let against;
  if (opts.baseFile) {
    base = parseCargoLock(readText(opts.baseFile, `the base lock ${opts.baseFile}`), "the base lock");
    against = opts.baseFile;
  } else {
    const picked = opts.base === "auto" ? autoBase({ env, now }) : { rev: opts.base, why: "--base" };
    base = lockAt(picked.rev, opts.lock, undefined);
    against = picked.rev ? `${picked.rev} (${picked.why})` : picked.why;
  }

  const added = addedCrates(base, head);
  log(`crate-age: ${opts.lock} against ${against}`);
  log(
    `crate-age: ${added.length} added version(s); each must be at least ${MIN_DAYS} days old ` +
      `on crates.io (now ${new Date(now).toISOString()})`,
  );
  const lookUps = { members, now, fetchImpl, sleep, clock, api, pace: pacer({ sleep, clock }) };
  const results = await checkCrates(added, lookUps);

  // An exception's item must be in the lock now, from crates.io. One that this change does
  // not add is looked up too, so a later edit cannot stretch its `until`.
  const dated = new Map();
  for (const r of results) if (r.status !== "member") dated.set(id(r), r);
  const inLock = new Map();
  for (const e of head) if (CRATES_IO_SOURCES.has(e.source)) inLock.set(id(e), e);
  const extra = exceptions
    .map((x) => inLock.get(id(x)))
    .filter((e) => e !== undefined && !dated.has(id(e)));
  if (extra.length > 0) {
    for (const r of await checkCrates(extra, lookUps)) dated.set(id(r), r);
  }
  const { letIn, problems, notes } = judgeExceptions(exceptions, {
    now,
    keyOf: id,
    shownOf: shown,
    present: (key) => inLock.has(key),
    dated: (key) => dated.get(key),
  });

  for (const r of results) {
    if (r.status === "member") log(`  member  ${shown(r)}: a workspace member, not looked up`);
    else if (r.status === "unknown") log(`  UNKNOWN ${shown(r)}: ${r.why}`);
    else if (r.status === "yanked") log(`  YANKED  ${shown(r)}`);
    else {
      let tail = "";
      if (r.status === "young") {
        tail = `, clears ${r.clears}`;
        if (letIn.has(id(r))) {
          r.status = "let in";
          tail += `, let in by an exception until ${letIn.get(id(r))}`;
        }
      }
      const tag = r.status === "ok" ? "ok     " : "YOUNG  ";
      log(`  ${tag} ${shown(r)} published ${r.published}, ${r.ageDays.toFixed(2)} days${tail}`);
    }
  }
  for (const r of results.filter((x) => x.status === "let in")) {
    log(
      `::warning::crate-age: ${shown(r)} is younger than ${MIN_DAYS} days and was let in by an ` +
        `exception until ${letIn.get(id(r))}`,
    );
  }
  for (const note of notes) log(`crate-age: ${note}`);
  for (const problem of problems) log(`crate-age: FAIL: ${problem}`);
  const count = (s) => results.filter((r) => r.status === s).length;
  const [young, yanked, unknown] = [count("young"), count("yanked"), count("unknown")];
  if (young + yanked + unknown > 0) {
    log(
      `crate-age: FAIL: ${young} younger than ${MIN_DAYS} days, ${yanked} yanked, ${unknown} ` +
        "of unknown age or origin. Pin the newest version that is old enough " +
        "(cargo update -p NAME --precise VERSION), or wait until the 'clears' time.",
    );
    return 1;
  }
  if (problems.length > 0) return 1;
  log("crate-age: OK");
  return 0;
}

// Run as a script, not imported by the self-test. Real paths on both sides: a checkout
// under a symlink or junction must not skip the gate and exit 0.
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
      const what = err instanceof GateError ? err.message : `unexpected ${kind(err)}`;
      console.error(`crate-age: ERROR: ${what}`);
      process.exitCode = 2;
    },
  );
}
