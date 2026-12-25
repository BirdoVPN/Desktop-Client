// Self-test of the action-age gate (MR-3047 part 2): node --test scripts/ci/action-age.node-test.mjs
// GitHub is a stand-in here. No test uses the network. The first part follows the self-test
// drafted for the website's gate (MR-3068); the exceptions and this repository's files follow.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { EXCEPTIONS, USER_AGENT, addedActions, checkAction, main, usesIn } from "./action-age.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const NOW = Date.parse("2026-12-14T12:00:00Z");
const daysAgo = (n) => new Date(NOW - n * 24 * 60 * 60 * 1000).toISOString();
const SHA = "a".repeat(40);
const OTHER = "b".repeat(40);
const TAG_OBJECT = "c".repeat(40);
const LINE = `      - uses: some/action@${SHA} # v1.2.3`;

// GitHub's answers for some/action v1.2.3, 30 days old. A test changes one of them.
const REF = "/repos/some/action/git/ref/tags/v1.2.3";
const RELEASE = "/repos/some/action/releases/tags/v1.2.3";
const SUITES = `/repos/some/action/commits/${SHA}/check-suites?per_page=100`;
const COMMIT = `/repos/some/action/git/commits/${SHA}`;
const signed = (days, verified = true) => ({ [COMMIT]: { verification: { verified, verified_at: daysAgo(days) } } });
const GITHUB = {
  [REF]: { object: { type: "commit", sha: SHA } },
  [RELEASE]: { published_at: daysAgo(30), immutable: false },
  [SUITES]: { check_suites: [{ created_at: daysAgo(2) }, { created_at: daysAgo(31) }] },
};
// new/one v2 at OTHER: an immutable release, 1 day old.
const YOUNG = {
  "/repos/new/one/git/ref/tags/v2": { object: { type: "commit", sha: OTHER } },
  "/repos/new/one/releases/tags/v2": { published_at: daysAgo(1), updated_at: daysAgo(1), immutable: true },
};
const YOUNG_LINE = `    - uses: new/one@${OTHER} # v2`;

function github(changes = {}, calls = []) {
  const answers = { ...GITHUB, ...changes };
  return async (url, options) => {
    const path = url.replace("https://api.github.com", "");
    calls.push({ path, headers: options.headers, signal: options.signal });
    const answer = answers[path];
    if (answer instanceof Error) throw answer;
    const status = typeof answer === "number" ? answer : answer === undefined ? 404 : 200;
    return { ok: status === 200, status, json: async () => answer };
  };
}

const check = (changes, line = LINE) =>
  checkAction(usesIn(line)[0], { now: NOW, fetchImpl: github(changes), pause: 0 });

test("an action whose tag, release and commit are all old enough passes", async () => {
  const r = await check();
  assert.equal(r.status, "ok");
  assert.equal(r.since, daysAgo(30));
  assert.equal(r.published, daysAgo(30));
});

test("an annotated tag is followed to its commit", async () => {
  const tag = { [REF]: { object: { type: "tag", sha: TAG_OBJECT } } };
  const object = (sha) => ({ [`/repos/some/action/git/tags/${TAG_OBJECT}`]: { object: { type: "commit", sha } } });
  assert.equal((await check({ ...tag, ...object(SHA) })).status, "ok");
  assert.match((await check({ ...tag, ...object(OTHER) })).why, /does not point to this commit/);
});

test("7 days is the line, for the release", async () => {
  const at = (days) => check({ [RELEASE]: { published_at: daysAgo(days) } });
  assert.equal((await at(7)).status, "ok");
  const young = await at(6.99);
  assert.equal(young.status, "young");
  assert.equal(young.clears, new Date(Date.parse(daysAgo(6.99)) + 7 * 24 * 60 * 60 * 1000).toISOString());
});

test("an old release whose tag was moved to a new commit is young", async () => {
  const r = await check({ [SUITES]: { check_suites: [{ created_at: daysAgo(1) }] } });
  assert.equal(r.status, "young");
  assert.equal(r.since, daysAgo(1));
  assert.equal(r.published, daysAgo(1));
});

// An immutable release, published and last changed so many days ago; its commit has no check suite.
const locked = (published, changed) => ({
  [RELEASE]: { published_at: daysAgo(published), updated_at: changed && daysAgo(changed), immutable: true },
  [SUITES]: undefined,
});

test("an immutable release dates its commit by itself, but has to be 7 days old too", async () => {
  assert.equal((await check(locked(8, 8))).status, "ok");
  assert.equal((await check(locked(6, 6))).status, "young");
});

test("an old release that was made immutable later is as old as its last change", async () => {
  const r = await check(locked(400, 1));
  assert.equal(r.status, "young");
  assert.equal(r.since, daysAgo(1));
  assert.equal(r.published, daysAgo(1));
  // A change from before the publication, on a draft, does not make it older.
  assert.equal((await check(locked(6, 30))).status, "young");
  // Without the time of the last change nothing says since when the tag has been fixed.
  const undated = await check(locked(400));
  assert.equal(undated.status, "unknown");
  assert.match(undated.why, /does not say when the release v1\.2\.3 was last changed/);
});

test("when GitHub has dropped the check suites, the time it verified the commit's signature counts", async () => {
  const none = { [SUITES]: { total_count: 0, check_suites: [] } };
  const old = await check({ ...none, ...signed(400) });
  assert.equal(old.status, "ok");
  assert.equal(old.since, daysAgo(30), "the release is the later one");
  // The tag of an old release, moved to a new signed commit.
  const moved = await check({ ...none, ...signed(1) });
  assert.equal(moved.status, "young");
  assert.equal(moved.published, daysAgo(1));
  // A check suite, which is of this repository, wins over a signature seen in a fork.
  const suite = { [SUITES]: { check_suites: [{ created_at: daysAgo(1) }] } };
  assert.equal((await check({ ...suite, ...signed(400) })).status, "young");
  // Not a signature that GitHub could not verify.
  assert.equal((await check({ ...none, ...signed(400, false) })).status, "unknown");
});

test("what GitHub cannot confirm is unknown", async () => {
  const cases = [
    [{ [REF]: undefined }, /does not point to this commit/],
    [{ [REF]: { object: { type: "commit", sha: OTHER } } }, /does not point to this commit/],
    [{ [RELEASE]: undefined }, /no published release/],
    [{ [RELEASE]: { published_at: null } }, /no published release/],
    [{ [SUITES]: undefined }, /no check suite .* and no verified signature/],
    [{ [SUITES]: { check_suites: [] } }, /no check suite/],
    [{ [SUITES]: { check_suites: [{ created_at: "soon" }] } }, /no check suite/],
    [{ [SUITES]: { check_suites: [] }, [COMMIT]: { verification: { verified: true, verified_at: null } } }, /no check suite/],
  ];
  for (const [changes, why] of cases) {
    const r = await check(changes);
    assert.equal(r.status, "unknown");
    assert.match(r.why, why);
  }
});

test("a line that names no commit, no tag or no GitHub repository is unknown without a question to GitHub", async () => {
  const lines = [
    "uses: some/action@v1.2.3",
    `uses: some/action@${SHA.slice(0, 12)} # v1.2.3`,
    `uses: some/action@${SHA}`,
    `uses: some/action@${SHA} # main`,
    `uses: "some/action@${SHA}" # v1.2.3`,
    `- { uses: some/action@${SHA} }`,
    `"uses": some/action@${SHA} # v1.2.3`,
    "uses: >-",
    "uses: docker://alpine:3.20",
    "uses: ./tools/action",
    "uses: ./.github/../tools/action",
  ];
  for (const line of lines) {
    const found = usesIn(`    steps:\n      ${line}\n`);
    assert.equal(found.length, 1, line);
    const calls = [];
    const r = await checkAction(found[0], { now: NOW, fetchImpl: github({}, calls) });
    assert.equal(r.status, "unknown", line);
    assert.equal(calls.length, 0, line);
  }
});

test("the repository's own actions and comments are left out", () => {
  const text = ["      - uses: ./.github/actions/mine", "    uses: ./.github/workflows/ci.yml", `  # uses: x/y@${SHA}`];
  assert.deepEqual(usesIn(text.join("\r\n")), []);
});

test("only an action or a commit that the base does not have is added", () => {
  const moved = `        uses: some/action/sub@${OTHER} # v1.2.4`;
  assert.deepEqual(addedActions([LINE], [LINE.replace("some/action", "Some/Action/sub")]), []);
  assert.deepEqual(addedActions([LINE], [LINE, moved]).map((e) => e.id), [`some/action@${OTHER}`]);
  assert.equal(addedActions([], [LINE, LINE]).length, 1);
  // A second comment cannot hide behind the first one.
  assert.equal(addedActions([], [LINE, LINE.replace("v1.2.3", "v9")]).length, 2);
});

test("an API error stops the run, and a network error is tried three times", async () => {
  for (const status of [401, 403, 429]) await assert.rejects(check({ [REF]: status }), /could not read .*HTTP 4/);
  const calls = [];
  const fetchImpl = github({ [REF]: new TypeError("fetch failed: https://user@host") }, calls);
  await assert.rejects(
    checkAction(usesIn(LINE)[0], { now: NOW, fetchImpl, pause: 0 }),
    (err) => /TypeError/.test(err.message) && !err.message.includes("host"),
  );
  assert.equal(calls.length, 3);
  // A server error is tried three times too; a limit of requests is not tried again.
  for (const [status, tries] of [[500, 3], [429, 1], [403, 1]]) {
    const asked = [];
    const run = checkAction(usesIn(LINE)[0], { now: NOW, fetchImpl: github({ [REF]: status }, asked), pause: 0 });
    await assert.rejects(run, new RegExp(`HTTP ${status}`));
    assert.equal(asked.length, tries, `HTTP ${status}`);
  }
});

// ---- The command, in a repository of its own -----------------------------------------

function repository(t) {
  const cwd = mkdtempSync(join(tmpdir(), "action-age-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const git = (...args) =>
    execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], {
      cwd,
      stdio: "pipe",
    });
  mkdirSync(join(cwd, ".github", "workflows"), { recursive: true });
  mkdirSync(join(cwd, ".github", "actions", "mine"), { recursive: true });
  const write = (name, text) => writeFileSync(join(cwd, ".github", name), text);
  write("workflows/ci.yml", `${LINE}\n`);
  git("init", "-q");
  git("add", ".");
  git("commit", "-q", "-m", "base");
  const commit = () => {
    git("add", ".");
    git("commit", "-q", "-m", "more");
  };
  const run = async (changes, args = ["--base", "HEAD"], env = {}) => {
    const out = [];
    const calls = [];
    const options = { cwd, env, now: NOW, log: (l) => out.push(l), fetchImpl: github(changes, calls), pause: 0 };
    return { code: await main(args, options), out: out.join("\n"), calls };
  };
  return { cwd, write, run, commit };
}

test("nothing new: exit 0, and GitHub is not asked", async (t) => {
  const { run } = repository(t);
  const r = await run();
  assert.equal(r.code, 0);
  assert.equal(r.calls.length, 0);
  assert.match(r.out, /0 added action\(s\)/);
});

test("a new young action in a local action's file: exit 1, with its name and the time it clears", async (t) => {
  const { write, run } = repository(t);
  write("actions/mine/action.yml", `    - uses: new/one@${OTHER} # v2\n`);
  const r = await run(YOUNG);
  assert.equal(r.code, 1);
  assert.match(r.out, new RegExp(`YOUNG {3}new/one@${OTHER} v2 public since .*, 1\\.00 days, clears 2026-12-20T12:00`));
  assert.match(r.out, /action-age: FAIL: 1 younger than 7 days or not confirmed/);
});

test("an unknown one: exit 1, and the line cannot start a command in the log", async (t) => {
  const { write, run } = repository(t);
  write("workflows/new.yaml", "::error::x uses: y\n");
  const r = await run();
  assert.equal(r.code, 1);
  assert.match(r.out, /^ {2}UNKNOWN ::error::x\?uses:\?y: not written as/m);
});

test("GH_TOKEN is sent when there is one, and no empty header without; the User-Agent names this check", async (t) => {
  const { write, run } = repository(t);
  write("workflows/new.yml", `uses: new/one@${OTHER} # v2\n`);
  assert.equal((await run({}, undefined, { GH_TOKEN: "x" })).calls[0].headers.authorization, "Bearer x");
  const plain = (await run({}, undefined, { GH_TOKEN: "" })).calls[0].headers;
  assert.equal("authorization" in plain, false);
  assert.equal(plain["user-agent"], USER_AGENT);
  assert.equal(USER_AGENT, "action-age-check/1.0");
  // Each question has its own timeout.
  const { calls } = await run({}, undefined, {});
  assert.ok(calls.length > 0 && calls.every((c) => c.signal instanceof AbortSignal));
});

test("when GitHub refuses the login, the question is asked once more without it", async () => {
  const answer = github({}, []);
  const asked = [];
  const refusing = (open) => async (url, options) => {
    const login = "authorization" in options.headers;
    asked.push(login);
    return login || !open ? { ok: false, status: 403 } : answer(url, options);
  };
  const run = (open) => checkAction(usesIn(LINE)[0], { now: NOW, fetchImpl: refusing(open), auth: "x", pause: 0 });
  assert.equal((await run(true)).status, "ok");
  assert.deepEqual(asked, [true, false, true, false, true, false]);
  await assert.rejects(run(false), /HTTP 403, perhaps the limit/);
});

test("a wrong argument, a base that does not exist and a repository without actions stop the run", async (t) => {
  const { write, run } = repository(t);
  for (const args of [[], ["--base"], ["--base", "--all"], ["--head", "HEAD"], ["--base", "HEAD", "x"]]) {
    await assert.rejects(run({}, args), /usage/);
  }
  await assert.rejects(run({}, ["--base", "nowhere"]), /git ls-tree failed/);
  write("workflows/ci.yml", "jobs: {}\n");
  await assert.rejects(run(), /no action found/);
});

// ---- Exceptions (age-exceptions.mjs, shared with crate-age) ----------------------------

const exception = (fields = {}) => ({
  repo: "new/one",
  sha: OTHER,
  advisory: "GHSA-2345-6789-cfgh",
  reviewer: "a reviewer",
  reason: "a security fix",
  until: "2026-12-20",
  ...fields,
});
const writeExceptions = (cwd, list) => writeFileSync(join(cwd, EXCEPTIONS), JSON.stringify(list));

test("the exceptions file is .github/.action-age-exceptions.json", () => {
  assert.equal(EXCEPTIONS, ".github/.action-age-exceptions.json");
});

test("an exception lets a young security fix in, with a warning, and nothing else", async (t) => {
  const { cwd, write, run } = repository(t);
  write("workflows/new.yml", `${YOUNG_LINE}\n`);
  writeExceptions(cwd, [exception()]);
  const r = await run(YOUNG);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, new RegExp(`YOUNG {3}new/one@${OTHER} v2 .*, let in by an exception until 2026-12-20`));
  assert.match(r.out, new RegExp(`^::warning::action-age: new/one@${OTHER} is younger than 7 days and was let in`, "m"));
  assert.match(r.out, /action-age: OK$/);
  // It lifts YOUNG only: an action that GitHub cannot confirm still fails.
  const unknown = await run({ ...YOUNG, "/repos/new/one/git/ref/tags/v2": undefined });
  assert.equal(unknown.code, 1);
  assert.match(unknown.out, /UNKNOWN new\/one@b+ v2: the tag v2 does not point to this commit/);
  assert.match(unknown.out, /FAIL: exception for new\/one@b+ until 2026-12-20: the gate cannot confirm that item \(UNKNOWN\)/);
});

test("an exception that has ended, is unused or lives too long fails the run", async (t) => {
  const { cwd, write, run } = repository(t);
  write("workflows/new.yml", `${YOUNG_LINE}\n`);
  const cases = [
    [exception({ until: "2026-12-14" }), /it has ended, remove it/],
    [exception({ sha: "d".repeat(40) }), /nothing here has that item any more, remove it/],
    [exception({ until: "2026-12-28" }), /it ends more than 14 days after the item was published/],
  ];
  for (const [entry, why] of cases) {
    writeExceptions(cwd, [entry]);
    const r = await run(YOUNG);
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, new RegExp(`action-age: FAIL: exception for .*: ${why.source}`));
  }
  // 2026-12-27 is the last day: the release was published 2026-12-13T12:00Z.
  writeExceptions(cwd, [exception({ until: "2026-12-27" })]);
  assert.equal((await run(YOUNG)).code, 0);
});

test("an exception for an action that the change does not add is looked up too", async (t) => {
  const { cwd, write, run, commit } = repository(t);
  write("workflows/new.yml", `${YOUNG_LINE}\n`);
  commit();
  // Nothing is added against HEAD; the entry is still asked about, and still has its end.
  writeExceptions(cwd, [exception()]);
  const kept = await run(YOUNG);
  assert.equal(kept.code, 0, kept.out);
  assert.match(kept.out, /0 added action\(s\)/);
  assert.ok(kept.calls.some((c) => c.path === "/repos/new/one/releases/tags/v2"));
  writeExceptions(cwd, [exception({ until: "2026-12-28" })]);
  const stretched = await run(YOUNG);
  assert.equal(stretched.code, 1);
  assert.match(stretched.out, /ends more than 14 days after/);
  // Old enough by now: a note, and the run passes.
  writeExceptions(cwd, [exception({ until: "2026-12-15" })]);
  const old = { ...YOUNG, "/repos/new/one/releases/tags/v2": { published_at: daysAgo(8), updated_at: daysAgo(8), immutable: true } };
  const noted = await run(old);
  assert.equal(noted.code, 0, noted.out);
  assert.match(noted.out, /the item is old enough by now, remove it/);
});

test("two tags behind one commit: the one GitHub cannot confirm, or else the earlier, decides for an exception", async (t) => {
  const { cwd, write, run } = repository(t);
  write("workflows/new.yml", `${YOUNG_LINE}\n${YOUNG_LINE.replace("# v2", "# v3")}\n`);
  // v2 was published 2026-12-13T12:00Z, v3 2026-12-09T12:00Z: 2026-12-25 is too late for v3 only.
  const v3 = {
    "/repos/new/one/git/ref/tags/v3": { object: { type: "commit", sha: OTHER } },
    "/repos/new/one/releases/tags/v3": { published_at: daysAgo(5), updated_at: daysAgo(5), immutable: true },
  };
  writeExceptions(cwd, [exception({ until: "2026-12-25" })]);
  const late = await run({ ...YOUNG, ...v3 });
  assert.equal(late.code, 1, late.out);
  assert.match(late.out, /until 2026-12-25: it ends more than 14 days after the item was published/);
  writeExceptions(cwd, [exception({ until: "2026-12-23" })]);
  assert.equal((await run({ ...YOUNG, ...v3 })).code, 0);
  const unsure = await run({ ...YOUNG, ...v3, "/repos/new/one/git/ref/tags/v3": undefined });
  assert.equal(unsure.code, 1);
  assert.match(unsure.out, /until 2026-12-23: the gate cannot confirm that item \(UNKNOWN\)/);
});

test("an exceptions file that is not valid stops the run, and quotes nothing from it", async (t) => {
  const { cwd, run } = repository(t);
  const cases = [
    ["{", /is not valid JSON/],
    [JSON.stringify({}), /is not a list/],
    [JSON.stringify([{ ...exception(), extra: "x" }]), /entry 1 needs exactly these fields: repo, sha, advisory/],
    [JSON.stringify([exception({ advisory: "RUSTSEC-2026-0001" })]), /"advisory" is not a GHSA or CVE id/],
    [JSON.stringify([exception({ repo: "New/One" })]), /"repo" is not owner\/repository, in lower case/],
    [JSON.stringify([exception({ sha: SHA.slice(0, 12) })]), /"sha" is not the full commit hash/],
    [JSON.stringify([exception({ until: "2026-02-30" })]), /"until" is not a day/],
    [JSON.stringify([exception(), exception()]), /entry 2 is for an item that an earlier entry has/],
  ];
  for (const [text, why] of cases) {
    writeFileSync(join(cwd, EXCEPTIONS), text);
    await assert.rejects(run(), (err) => why.test(err.message) && !err.message.includes("a security fix"));
  }
});

// ---- This repository --------------------------------------------------------------------

test("this repository's .github: every action is pinned to a commit with a version tag", () => {
  const dir = join(ROOT, ".github");
  const files = readdirSync(dir, { recursive: true }).filter((n) => /\.ya?ml$/.test(n));
  const found = files.flatMap((n) => usesIn(readFileSync(join(dir, n), "utf8")));
  assert.ok(found.length > 20);
  assert.deepEqual(found.filter((e) => e.why).map((e) => e.id), []);
});

test("tests.yml: an action-age job runs the self-test, then the gate, and All checks needs it", () => {
  const yml = readFileSync(join(ROOT, ".github", "workflows", "tests.yml"), "utf8");
  const job = /\n {2}action-age:\n([\s\S]*?)\n {2}[a-z-]+:\n/.exec(yml)?.[1];
  assert.ok(job, "tests.yml has an action-age job");
  assert.match(job, /\n {4}needs: changes\n/);
  assert.match(job, /\n {4}if: needs\.changes\.outputs\.code == 'true'\n/);
  assert.match(job, /persist-credentials: false/);
  assert.match(job, /fetch-depth: 0/);
  assert.match(job, /\n {4}permissions:\n {6}contents: read\n/);
  assert.match(job, /\n {10}GH_TOKEN: \$\{\{ github\.token \}\}\n/);
  const steps = job.indexOf("node --test scripts/ci/action-age.node-test.mjs");
  const gate = job.indexOf("node scripts/ci/action-age.mjs --base auto");
  assert.ok(steps > 0 && gate > steps, "the self-test runs first, then the gate");
  const all = /\n {2}all-checks:\n[\s\S]*?\n {4}needs:\n((?: {6}- [a-z-]+\n)+)/.exec(yml)?.[1] ?? "";
  assert.ok(/- action-age\n/.test(all), "All checks needs action-age");
});
