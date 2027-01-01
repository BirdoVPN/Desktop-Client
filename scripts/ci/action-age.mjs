#!/usr/bin/env node
// Action-age gate (MR-3047 part 2): lock-age's rule for GitHub Actions. Every action that a
// change adds to .github, or moves to another commit, must have been public for at least
// 7 days. Dependabot's cooldown holds that for its own pull requests only. It follows the
// gate drafted for the website (MR-3068).
//
//   node scripts/ci/action-age.mjs --base auto           (CI: autoBase in lock-age.mjs)
//   node scripts/ci/action-age.mjs --base origin/main    (any git revision)
//
// An action is written `uses: owner/repo@<40 hex digits> # <tag>`. It passes when
// - the tag points to that commit today,
// - the tag's release was published at least 7 days ago, and
// - the commit itself was on GitHub 7 days ago. A commit's own date proves nothing, its
//   author writes it, and a tag of an old release can be moved to a new commit. So the
//   gate takes GitHub's first check suite for the commit. GitHub drops check suites after
//   some months; when there is none, it takes the time at which GitHub first verified the
//   commit's signature (verified_at), which GitHub keeps. For an immutable release the
//   gate takes the later of its publication and its last change, because an old release
//   can be made immutable later; from then on GitHub lets nobody move its tag.
// All these times are GitHub's own. Anything else is UNKNOWN and fails: no commit hash, no
// tag, no release, a container image. UNKNOWN means "not confirmed", not "an attack".
//
// A young security fix can be let in by an entry in .github/.action-age-exceptions.json
// (repo, sha, advisory, reviewer, reason, until): the rules are those of crate-age, in
// age-exceptions.mjs. An entry lifts YOUNG only. An entry for an action that the change
// does not add is looked up too, so a later edit cannot stretch its end; so "nothing added,
// no request" holds only while the file has no entry.
//
// Exit 0: every added action is old enough. 1: one is younger or unknown, or an exception
// fails a rule. 2: a usage, file, git or API error (it fails closed). GH_TOKEN is optional:
// without it GitHub answers 60 requests an hour, and an added action takes two to five.
//
// Limits: it reads lines, not YAML, and refuses a `uses:` line it does not know. It does
// not look at what an action itself downloads or which other actions it uses. An old
// release that is not immutable, with an unsigned commit and no check suite left, stays
// UNKNOWN, and no exception lifts that: pin a newer release.

import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { GH_ADVISORY, judgeExceptions, readExceptions } from "./age-exceptions.mjs";
import { autoBase, GateError, MIN_DAYS } from "./lock-age.mjs";

const API = "https://api.github.com";
const DAY_MS = 24 * 60 * 60 * 1000;
const YAML = /\.ya?ml$/;
export const USER_AGENT = "action-age-check/1.0";
export const EXCEPTIONS = ".github/.action-age-exceptions.json";

// Plain characters only, so that a crafted line cannot start a workflow command in the log.
const printable = (text) => String(text).replace(/[^\w@/.~+:-]/g, "?").slice(0, 160);

/**
 * The actions a workflow or action file uses: { id, repo, sha, tag }, or { id, why } for one
 * that cannot be dated. The repository's own actions and workflows below .github are left
 * out: what they use is read in their own files.
 */
export function usesIn(text) {
  const found = [];
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*#/.test(line) || !/\buses["']?\s*:/.test(line)) continue;
    const plain = /^\s*(?:- )?uses: ([^\s"'#]+)(?:\s+#\s*(\S*).*)?\s*$/.exec(line);
    if (!plain) {
      found.push({ id: line.trim(), why: "not written as `uses: owner/repo@<commit> # <tag>`" });
      continue;
    }
    const [, ref, tag = ""] = plain;
    if (/^\.\/\.github\/[\w./-]+$/.test(ref) && !ref.includes("..")) continue;
    const pinned = /^([\w.-]+\/[\w.-]+)(?:\/[\w./-]+)?@([0-9a-f]{40})$/i.exec(ref);
    if (!pinned) {
      found.push({ id: ref, why: "not an action of a GitHub repository at a full commit hash" });
      continue;
    }
    const [repo, sha] = [pinned[1].toLowerCase(), pinned[2].toLowerCase()];
    const entry = { id: `${repo}@${sha}`, repo, sha, tag };
    if (!/^v?\d[\w.-]*$/.test(tag)) entry.why = "no version tag in the comment behind it";
    found.push(entry);
  }
  return found;
}

/** Every action in `head` (a list of file texts) that no file of `base` uses at that commit. */
export function addedActions(base, head) {
  const had = new Set(base.flatMap(usesIn).map((e) => e.id));
  const added = new Map();
  for (const entry of head.flatMap(usesIn)) {
    // Two comments behind one commit: both tags are looked up.
    if (!had.has(entry.id)) added.set(`${entry.id} ${entry.tag ?? ""}`, entry);
  }
  return [...added.values()].sort((a, b) => (a.id < b.id ? -1 : 1));
}

// GitHub's answer, or null when it knows no such tag, release or commit.
async function get(path, { fetchImpl, auth, pause = 1000 }) {
  let login = auth;
  let reason;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetchImpl(`${API}${path}`, {
        headers: {
          accept: "application/vnd.github+json",
          "user-agent": USER_AGENT,
          ...(login && { authorization: `Bearer ${login}` }),
        },
        signal: AbortSignal.timeout(30_000),
      });
      if (res.ok) return await res.json();
      if (res.status === 404 || res.status === 422) return null;
      reason = `HTTP ${Number(res.status)}`;
      if (login && (res.status === 401 || res.status === 403)) {
        // A workflow's login covers its own repository. These are public: ask without it.
        login = undefined;
        continue;
      }
      if (res.status === 403 || res.status === 429) {
        reason += ", perhaps the limit of requests an hour";
        break;
      }
    } catch (err) {
      reason = String(err?.name ?? "error");
    }
    if (attempt < 3) await new Promise((done) => setTimeout(done, pause * attempt));
  }
  throw new GateError(`could not read ${printable(path)} from GitHub (${reason})`);
}

/** Since when an action has been public. status: "ok" (at least 7 days), "young" or "unknown". */
export async function checkAction(entry, { now, ...api }) {
  const unknown = (why) => ({ ...entry, status: "unknown", why });
  if (entry.why) return unknown(entry.why);
  const { repo, sha, tag } = entry;

  // An annotated tag is an object of its own, which names the commit.
  let target = (await get(`/repos/${repo}/git/ref/tags/${tag}`, api))?.object;
  if (target?.type === "tag") target = (await get(`/repos/${repo}/git/tags/${target.sha}`, api))?.object;
  if (target?.type !== "commit" || target.sha !== sha) {
    return unknown(`the tag ${tag} does not point to this commit`);
  }

  const release = await get(`/repos/${repo}/releases/tags/${tag}`, api);
  let since = Date.parse(release?.published_at ?? "");
  if (!Number.isFinite(since)) return unknown(`no published release for the tag ${tag}`);

  if (release.immutable === true) {
    const changed = Date.parse(release.updated_at ?? "");
    if (!Number.isFinite(changed)) return unknown(`GitHub does not say when the release ${tag} was last changed`);
    since = Math.max(since, changed);
  } else {
    const answer = await get(`/repos/${repo}/commits/${sha}/check-suites?per_page=100`, api);
    const seen = (answer?.check_suites ?? []).map((s) => Date.parse(s?.created_at ?? ""));
    let first = Math.min(...seen.filter(Number.isFinite));
    if (!Number.isFinite(first)) {
      // Only then: a signature is also verified in a fork, a check suite is this repository's.
      const signature = (await get(`/repos/${repo}/git/commits/${sha}`, api))?.verification;
      first = signature?.verified === true ? Date.parse(signature.verified_at ?? "") : NaN;
    }
    if (!Number.isFinite(first)) {
      return unknown("GitHub has no check suite (it drops old ones) and no verified signature that dates the commit");
    }
    since = Math.max(since, first);
  }
  const ageDays = (now - since) / DAY_MS;
  const at = new Date(since).toISOString();
  return {
    ...entry,
    status: ageDays >= MIN_DAYS ? "ok" : "young",
    since: at,
    published: at, // what age-exceptions.mjs counts its 14 days from
    ageDays,
    clears: new Date(since + MIN_DAYS * DAY_MS).toISOString(),
  };
}

function git(args, cwd) {
  try {
    const options = { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] };
    return execFileSync("git", args, options);
  } catch {
    throw new GateError(`git ${args[0]} failed`);
  }
}

// The YAML files below .github, at a revision and in the working tree.
function filesAt(rev, cwd) {
  if (rev === null) return [];
  const names = git(["ls-tree", "-r", "-z", "--name-only", rev, "--", ".github"], cwd).split("\0");
  return names.filter((n) => YAML.test(n)).map((n) => git(["show", `${rev}:./${n}`], cwd));
}

function filesNow(cwd) {
  try {
    const dir = join(cwd, ".github");
    const names = readdirSync(dir, { recursive: true }).filter((n) => YAML.test(n));
    return names.map((n) => readFileSync(join(dir, n), "utf8"));
  } catch {
    throw new GateError("could not read .github");
  }
}

const keyOf = (x) => `${x.repo}@${x.sha}`;
const shown = (x) => `${printable(x.repo)}@${printable(x.sha)}`;

// One result per action: one that cannot be confirmed wins, then the earliest time, which
// gives an exception the shortest life.
function keep(dated, r) {
  const had = dated.get(r.id);
  const sure = (x) => x.status === "ok" || x.status === "young";
  if (!had || (sure(had) && (!sure(r) || Date.parse(r.published) < Date.parse(had.published)))) dated.set(r.id, r);
}

export async function main(
  argv,
  { cwd = ".", env = process.env, now = Date.now(), log = console.log, fetchImpl = fetch, pause } = {},
) {
  if (argv.length !== 2 || argv[0] !== "--base" || !argv[1] || argv[1].startsWith("-")) {
    throw new GateError("usage: action-age.mjs --base <git revision | auto>");
  }
  const exceptions = readExceptions(join(cwd, EXCEPTIONS), {
    label: EXCEPTIONS,
    keys: {
      repo: [(v) => /^[\w.-]+\/[\w.-]+$/.test(v) && v === v.toLowerCase(), "owner/repository, in lower case"],
      sha: [(v) => /^[0-9a-f]{40}$/.test(v), "the full commit hash, in lower case"],
    },
    advisory: GH_ADVISORY,
    advisoryWhat: "a GHSA or CVE id: exceptions are for security fixes only",
    keyOf,
  });
  const { rev, why } = argv[1] === "auto" ? autoBase({ env, now, cwd }) : { rev: argv[1], why: "--base" };
  const head = filesNow(cwd);
  if (!head.some((text) => usesIn(text).length > 0)) throw new GateError("no action found in .github");
  const added = addedActions(filesAt(rev, cwd), head);
  log(`action-age: .github against ${rev ? `${rev} (${why})` : why}`);
  log(
    `action-age: ${added.length} added action(s); each must be public for at least ${MIN_DAYS} days ` +
      `(now ${new Date(now).toISOString()})`,
  );

  const api = { now, fetchImpl, pause, auth: env.GH_TOKEN };
  const results = [];
  for (const entry of added) results.push(await checkAction(entry, api));

  // An exception's action must be used in .github now. One that this change does not add is
  // looked up too, so a later edit cannot stretch its `until`.
  const dated = new Map();
  for (const r of results) keep(dated, r);
  const inUse = addedActions([], head);
  const wanted = new Set(exceptions.map(keyOf));
  const checked = new Set(added.map((e) => `${e.id} ${e.tag ?? ""}`));
  for (const entry of inUse) {
    if (wanted.has(entry.id) && !checked.has(`${entry.id} ${entry.tag ?? ""}`)) keep(dated, await checkAction(entry, api));
  }
  const { letIn, problems, notes } = judgeExceptions(exceptions, {
    now,
    keyOf,
    shownOf: shown,
    present: (key) => inUse.some((e) => e.id === key),
    dated: (key) => dated.get(key),
  });

  for (const r of results) {
    const name = [r.id, r.tag].filter(Boolean).map(printable).join(" ");
    if (r.status === "unknown") log(`  UNKNOWN ${name}: ${r.why}`);
    else {
      let tail = "";
      if (r.status === "young") {
        tail = `, clears ${r.clears}`;
        if (letIn.has(r.id)) {
          r.status = "let in";
          tail += `, let in by an exception until ${letIn.get(r.id)}`;
        }
      }
      log(`  ${r.status === "ok" ? "ok     " : "YOUNG  "} ${name} public since ${r.since}, ${r.ageDays.toFixed(2)} days${tail}`);
    }
  }
  for (const r of results.filter((x) => x.status === "let in")) {
    log(
      `::warning::action-age: ${printable(r.id)} is younger than ${MIN_DAYS} days and was let in by an ` +
        `exception until ${letIn.get(r.id)}`,
    );
  }
  for (const note of notes) log(`action-age: ${note}`);
  for (const problem of problems) log(`action-age: FAIL: ${problem}`);
  const failed = results.filter((r) => r.status === "young" || r.status === "unknown").length;
  if (failed) log(`action-age: FAIL: ${failed} younger than ${MIN_DAYS} days or not confirmed`);
  if (failed || problems.length > 0) return 1;
  log("action-age: OK");
  return 0;
}

// Run as a script, not imported by the self-test (as in lock-age.mjs).
const real = (p) => realpathSync(resolve(p)).toLowerCase();
if (process.argv[1] && real(process.argv[1]) === real(fileURLToPath(import.meta.url))) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      console.error(`action-age: ERROR: ${err instanceof GateError ? err.message : `unexpected ${err?.name}`}`);
      process.exitCode = 2;
    },
  );
}
