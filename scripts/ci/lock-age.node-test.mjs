// Self-test of scripts/ci/lock-age.mjs (MR-2828), run by CI right before the gate:
//   node --test scripts/ci/lock-age.node-test.mjs
// No network: the registry is a local HTTP server, and git runs in a temp repo.
// The last tests pin this repo's wiring: .npmrc's min-release-age, and the gate
// ahead of every `npm ci` in .github/workflows.

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { MIN_DAYS, addedVersions, autoBase, checkAges } from "./lock-age.mjs";

const SCRIPT = fileURLToPath(new URL("./lock-age.mjs", import.meta.url));
const ROOT = join(dirname(SCRIPT), "..", "..");
const DAY = 24 * 60 * 60 * 1000;
const NOW = Date.parse("2026-12-05T12:00:00.000Z");
const ago = (days) => new Date(NOW - days * DAY).toISOString();

const tgz = (name, version) =>
  `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${version}.tgz`;
const pkg = (name, version, extra = {}) => ({ version, resolved: tgz(name, version), ...extra });
const lockOf = (packages) => ({
  name: "fixture",
  lockfileVersion: 3,
  packages: { "": { name: "fixture" }, ...packages },
});
const ids = (entries) => entries.map((e) => `${e.name}@${e.version ?? "(no version)"}`);

// Publish times the fake registry serves.
const TIMES = {
  minimatch: { "11.0.9": ago(19), "11.0.10": ago(5) },
  "brace-expansion": { "5.0.12": ago(40) },
  "@scope/pkg": { "1.0.0": ago(MIN_DAYS) },
};
const fakeFetch =
  (times, calls = []) =>
  async (url) => {
    calls.push(url);
    const name = decodeURIComponent(url.slice(url.lastIndexOf("/") + 1));
    if (!(name in times)) return { ok: false, status: 404, json: async () => ({}) };
    return { ok: true, status: 200, json: async () => ({ name, time: times[name] }) };
  };

let server;
let registry;
before(async () => {
  server = createServer((req, res) => {
    const name = decodeURIComponent(req.url.slice(1));
    if (!(name in TIMES)) {
      res.writeHead(404).end("{}");
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ name, time: TIMES[name] }));
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  registry = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const tmp = () => mkdtempSync(join(tmpdir(), "lock-age-"));

// The CLI as CI runs it, with a clean GitHub environment unless one is given.
function cli(args, { cwd = ROOT, env = {} } = {}) {
  const clean = Object.fromEntries(
    Object.entries(process.env).filter(
      ([k]) => !k.startsWith("GITHUB_") && !k.startsWith("LOCK_AGE_"),
    ),
  );
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, [SCRIPT, ...args], {
      cwd,
      env: {
        ...clean,
        LOCK_AGE_REGISTRY: registry,
        LOCK_AGE_NOW: new Date(NOW).toISOString(),
        ...env,
      },
    });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("error", fail);
    child.on("close", (code) => done({ code, out }));
  });
}

// What the gate may print: its own lock-age lines and one line per entry, with
// nothing from a lock but the entry's name@version, and nothing from the environment.
const MARK = "MARKER-4242";
function onlyNamesAndAges(out) {
  for (const line of out.split(/\r?\n/).filter(Boolean)) {
    assert.match(line, /^(lock-age: |  (ok|YOUNG|UNKNOWN) )/, `unexpected output line: ${line}`);
  }
  assert.ok(!out.includes(MARK), "the output quotes the lock");
  assert.ok(!out.includes("example.invalid"), "the output quotes a URL from the lock");
}

test("only versions the base lock lacks are added; a version that moved is not", () => {
  const base = lockOf({
    "node_modules/minimatch": pkg("minimatch", "11.0.9"),
    "node_modules/brace-expansion": pkg("brace-expansion", "5.0.12"),
  });
  const head = lockOf({
    "node_modules/minimatch": pkg("minimatch", "11.0.10"),
    "node_modules/eslint/node_modules/minimatch": pkg("minimatch", "11.0.9"),
    "node_modules/x/node_modules/brace-expansion": pkg("brace-expansion", "5.0.12"),
  });
  assert.deepEqual(ids(addedVersions(base, head)), ["minimatch@11.0.10"]);
  assert.deepEqual(ids(addedVersions(null, head)), [
    "brace-expansion@5.0.12",
    "minimatch@11.0.10",
    "minimatch@11.0.9",
  ]);
});

test("the root, workspace folders, links and bundled dependencies are not checked; an alias is", () => {
  const head = lockOf({
    "packages/app": { name: "app", version: "1.0.0" },
    "node_modules/app": { resolved: "packages/app", link: true },
    "node_modules/parent/node_modules/bundled": { version: "0.0.1", inBundle: true },
    "node_modules/mm-old": pkg("minimatch", "11.0.9", { name: "minimatch" }),
  });
  assert.deepEqual(ids(addedVersions(null, head)), ["minimatch@11.0.9"]);
  assert.throws(() => addedVersions(null, { lockfileVersion: 1, dependencies: {} }), /packages/);
});

test("an installed entry with no version cannot be dated: it is added, and it fails", async () => {
  const head = lockOf({ "node_modules/nameless": { resolved: tgz("nameless", "1.0.0") } });
  const added = addedVersions(lockOf({}), head);
  assert.deepEqual(ids(added), ["nameless@(no version)"]);
  const calls = [];
  const [r] = await checkAges(added, { now: NOW, fetchImpl: fakeFetch(TIMES, calls) });
  assert.equal(r.status, "unknown");
  assert.deepEqual(calls, []);
});

test("younger than 7 days fails, exactly 7 passes, no publish time is unknown", async () => {
  const calls = [];
  const added = [
    { name: "minimatch", version: "11.0.10", resolved: tgz("minimatch", "11.0.10") },
    { name: "minimatch", version: "11.0.9", resolved: tgz("minimatch", "11.0.9") },
    { name: "minimatch", version: "99.0.0", resolved: tgz("minimatch", "99.0.0") },
    { name: "@scope/pkg", version: "1.0.0", resolved: tgz("@scope/pkg", "1.0.0") },
    { name: "gone", version: "1.0.0", resolved: tgz("gone", "1.0.0") },
  ];
  const r = await checkAges(added, {
    now: NOW,
    fetchImpl: fakeFetch(TIMES, calls),
    registry: "https://r",
  });
  assert.deepEqual(
    r.map((x) => `${x.name}@${x.version} ${x.status}`),
    [
      "minimatch@11.0.10 young",
      "minimatch@11.0.9 ok",
      "minimatch@99.0.0 unknown",
      "@scope/pkg@1.0.0 ok",
      "gone@1.0.0 unknown",
    ],
  );
  assert.equal(r[0].clears, new Date(NOW + 2 * DAY).toISOString());
  // One request per name, a scoped name with its slash escaped.
  assert.deepEqual(calls.sort(), [
    "https://r/@scope%2Fpkg",
    "https://r/gone",
    "https://r/minimatch",
  ]);
});

test("a version not from the npm registry is unknown, and nothing is fetched for it", async () => {
  const calls = [];
  const added = [
    { name: "dep", version: "1.0.0", resolved: "git+ssh://git@example.invalid/dep.git#abc" },
  ];
  const [r] = await checkAges(added, { now: NOW, fetchImpl: fakeFetch(TIMES, calls) });
  assert.equal(r.status, "unknown");
  assert.ok(!r.why.includes("example.invalid"), "the reason must not quote the lock's URL");
  assert.deepEqual(calls, []);
});

test("a registry that keeps failing is an error, not a pass, and the error names no URL", async () => {
  let n = 0;
  const failing = async () => {
    n++;
    throw new Error("ECONNRESET");
  };
  const added = [{ name: "minimatch", version: "11.0.9", resolved: tgz("minimatch", "11.0.9") }];
  await assert.rejects(
    checkAges(added, { now: NOW, fetchImpl: failing, registry: "https://registry-host.invalid" }),
    (err) =>
      /could not read the publish times of minimatch/.test(err.message) &&
      !err.message.includes("registry-host"),
  );
  assert.equal(n, 3);
});

test("the CLI fails on a planted young version, and passes the same lock once it is 7 days old", async () => {
  const dir = tmp();
  try {
    const base = lockOf({ "node_modules/minimatch": pkg("minimatch", "11.0.9") });
    const head = lockOf({ "node_modules/minimatch": pkg("minimatch", "11.0.10") });
    writeFileSync(join(dir, "base.json"), JSON.stringify(base));
    writeFileSync(join(dir, "lock.json"), JSON.stringify(head));
    const args = ["--base-file", join(dir, "base.json"), "--lock", join(dir, "lock.json")];

    const young = await cli(args);
    assert.equal(young.code, 1, young.out);
    assert.match(
      young.out,
      /YOUNG\s+minimatch@11\.0\.10 published .*, clears 2026-12-07T12:00:00\.000Z/,
    );
    assert.match(young.out, /lock-age: FAIL: 1 younger than 7 days, 0 of unknown age/);

    const later = await cli(args, { env: { LOCK_AGE_NOW: new Date(NOW + 2 * DAY).toISOString() } });
    assert.equal(later.code, 0, later.out);
    assert.match(later.out, /ok\s+minimatch@11\.0\.10 .*\nlock-age: OK/);

    const down = await cli(args, { env: { LOCK_AGE_REGISTRY: "http://127.0.0.1:9" } });
    assert.equal(down.code, 2, down.out);
    assert.match(down.out, /lock-age: ERROR: could not read the publish times of minimatch/);
    assert.ok(!down.out.includes("127.0.0.1:9"), "the error must not quote the environment");

    assert.equal((await cli(["--lock", join(dir, "lock.json")])).code, 2);
    assert.equal((await cli([...args, "--bogus", "1"])).code, 2);
    for (const run of [young, later, down]) onlyNamesAndAges(run.out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a lock, base lock or event file it cannot read fails closed, and the error quotes none of it", async () => {
  const dir = tmp();
  try {
    const good = JSON.stringify(lockOf({ "node_modules/minimatch": pkg("minimatch", "11.0.9") }));
    const broken = `{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0","resolved":"https://u:${MARK}@example.invalid/x.tgz"}`;
    writeFileSync(join(dir, "good.json"), good);
    writeFileSync(join(dir, "broken.json"), broken);
    const runs = [
      [["--base-file", join(dir, "good.json"), "--lock", join(dir, "broken.json")]],
      [["--base-file", join(dir, "broken.json"), "--lock", join(dir, "good.json")]],
      [
        ["--base", "auto", "--lock", join(dir, "good.json")],
        { GITHUB_EVENT_NAME: "push", GITHUB_EVENT_PATH: join(dir, "broken.json") },
      ],
    ];
    for (const [args, env] of runs) {
      const r = await cli(args, { env });
      assert.equal(r.code, 2, r.out);
      assert.match(r.out, /^lock-age: ERROR: .* is not valid JSON$/m);
      onlyNamesAndAges(r.out);
    }
    const missing = await cli([
      "--base-file",
      join(dir, "good.json"),
      "--lock",
      join(dir, "no.json"),
    ]);
    assert.equal(missing.code, 2, missing.out);
    assert.match(missing.out, /^lock-age: ERROR: could not read .*no\.json \(ENOENT\)$/m);
    onlyNamesAndAges(missing.out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an entry it cannot date fails the CLI, and is shown by its name@version only", async () => {
  const dir = tmp();
  try {
    const head = lockOf({
      "node_modules/x": { version: "1.0.0", resolved: `https://u:${MARK}@example.invalid/x.tgz` },
      "node_modules/nameless": { resolved: tgz("nameless", "1.0.0") },
      "node_modules/odd": { name: "odd\n::error::injected", version: "1.0.0" },
      "node_modules/minimatch": pkg("minimatch", "11.0.9"),
    });
    writeFileSync(join(dir, "base.json"), JSON.stringify(lockOf({})));
    writeFileSync(join(dir, "lock.json"), JSON.stringify(head));
    const r = await cli(["--base-file", join(dir, "base.json"), "--lock", join(dir, "lock.json")]);
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /^ {2}UNKNOWN x@1\.0\.0: /m);
    assert.match(r.out, /^ {2}UNKNOWN nameless@\(no version\): /m);
    assert.match(r.out, /^ {2}UNKNOWN odd\?\?\?error\?\?injected@1\.0\.0: /m);
    assert.match(r.out, /^ {2}ok {6}minimatch@11\.0\.9 /m);
    assert.match(r.out, /lock-age: FAIL: 0 younger than 7 days, 3 of unknown age/);
    onlyNamesAndAges(r.out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A temp repo with commits dated 20 and 2 days back, and a lock changed in the
// working tree. Hermetic: no global or system git config is read.
function repoWithHistory() {
  const dir = tmp();
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: join(dir, ".no-global-config"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "lock-age test",
    GIT_AUTHOR_EMAIL: "lock-age@example.invalid",
    GIT_COMMITTER_NAME: "lock-age test",
    GIT_COMMITTER_EMAIL: "lock-age@example.invalid",
  };
  writeFileSync(env.GIT_CONFIG_GLOBAL, "");
  const git = (args, extra = {}) =>
    execFileSync("git", args, { cwd: dir, env: { ...env, ...extra }, encoding: "utf8" }).trim();
  const commit = (packages, daysAgo) => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lockOf(packages)));
    git(["add", "package-lock.json"]);
    const date = `${Math.floor((NOW - daysAgo * DAY) / 1000)} +0000`; // git's own date format
    git(["commit", "-q", "-m", `lock ${daysAgo} days ago`], {
      GIT_AUTHOR_DATE: date,
      GIT_COMMITTER_DATE: date,
    });
    return git(["rev-parse", "HEAD"]);
  };
  git(["init", "-q"]);
  const old = commit({ "node_modules/brace-expansion": pkg("brace-expansion", "5.0.12") }, 20);
  const recent = commit(
    {
      "node_modules/brace-expansion": pkg("brace-expansion", "5.0.12"),
      "node_modules/minimatch": pkg("minimatch", "11.0.10"),
    },
    2,
  );
  writeFileSync(
    join(dir, "package-lock.json"),
    JSON.stringify(
      lockOf({
        "node_modules/brace-expansion": pkg("brace-expansion", "5.0.12"),
        "node_modules/minimatch": pkg("minimatch", "11.0.10"),
        "node_modules/@scope/pkg": pkg("@scope/pkg", "1.0.0"),
      }),
    ),
  );
  return { dir, old, recent };
}

test("--base auto: a PR is compared with its base, a push with where it moved from, the rest with 7 days back", async () => {
  const { dir, old, recent } = repoWithHistory();
  try {
    const event = (payload) => {
      const path = join(dir, ".event.json");
      writeFileSync(path, JSON.stringify(payload));
      return path;
    };
    const env = (name, payload) => ({ GITHUB_EVENT_NAME: name, GITHUB_EVENT_PATH: event(payload) });

    // Unit: the revision each event picks.
    const pick = (name, payload) => autoBase({ env: env(name, payload), now: NOW, cwd: dir }).rev;
    assert.equal(pick("pull_request", { pull_request: { base: { sha: recent } } }), recent);
    assert.equal(pick("push", { before: old }), old);
    assert.equal(pick("push", { before: "0".repeat(40) }), old);
    assert.equal(pick("workflow_dispatch", {}), old);
    assert.equal(autoBase({ env: {}, now: NOW, cwd: dir }).rev, old);
    assert.throws(
      () => pick("pull_request", { pull_request: { base: { sha: "f".repeat(40) } } }),
      /fetch-depth/,
    );

    // The CLI: the PR adds only @scope/pkg (7 days old: passes); a dispatch looks
    // back 7 days and also sees minimatch 11.0.10 from 2 days ago (5 days old: fails).
    const pr = await cli(["--base", "auto"], {
      cwd: dir,
      env: env("pull_request", { pull_request: { base: { sha: recent } } }),
    });
    assert.equal(pr.code, 0, pr.out);
    assert.match(pr.out, /1 added version\(s\)/);
    const dispatch = await cli(["--base", "auto"], { cwd: dir, env: env("workflow_dispatch", {}) });
    assert.equal(dispatch.code, 1, dispatch.out);
    assert.match(dispatch.out, /YOUNG\s+minimatch@11\.0\.10/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---- This repo's wiring --------------------------------------------------------

test(".npmrc sets min-release-age to the gate's 7 days", () => {
  const lines = readFileSync(join(ROOT, ".npmrc"), "utf8").split(/\r?\n/);
  assert.deepEqual(
    lines.filter((l) => /^\s*min-release-age\s*=/.test(l)).map((l) => l.replace(/\s+/g, "")),
    [`min-release-age=${MIN_DAYS}`],
  );
});

// Jobs of a workflow, by name: their lines, steps and `needs`.
function jobsOf(text) {
  const lines = text.split(/\r?\n/);
  const jobs = new Map();
  let job = null;
  for (const line of lines.slice(lines.findIndex((l) => /^jobs:\s*$/.test(l)) + 1)) {
    const head = /^ {2}([A-Za-z0-9_-]+):\s*(#.*)?$/.exec(line);
    if (head) jobs.set(head[1], (job = { name: head[1], lines: [] }));
    else if (/^\S/.test(line)) break;
    else if (job) job.lines.push(line);
  }
  for (const j of jobs.values()) {
    j.steps = [];
    for (const line of j.lines) {
      if (/^ {6}- /.test(line)) j.steps.push([line]);
      else if (j.steps.length && (/^ {7,}\S/.test(line) || line.trim() === ""))
        j.steps.at(-1).push(line);
    }
    j.needs = [];
    const at = j.lines.findIndex((l) => /^ {4}needs:/.test(l));
    if (at >= 0) {
      const inline = j.lines[at].replace(/^ {4}needs:\s*/, "").replace(/\s*#.*$/, "");
      if (inline)
        j.needs = inline
          .replace(/[[\]]/g, "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      for (let i = at + 1; !inline && /^ {6}- /.test(j.lines[i] ?? ""); i++) {
        j.needs.push(
          j.lines[i]
            .replace(/^ {6}- /, "")
            .replace(/\s*#.*$/, "")
            .trim(),
        );
      }
    }
    j.if = j.lines.find((l) => /^ {4}if:/.test(l)) ?? "";
  }
  return jobs;
}

const codeLines = (lines) => lines.filter((l) => !/^\s*#/.test(l));
const dockerfileInstalls =
  existsSync(join(ROOT, "Dockerfile")) &&
  /\bnpm ci\b/.test(readFileSync(join(ROOT, "Dockerfile"), "utf8"));
const installs = (step) =>
  codeLines(step).some(
    (l) =>
      /(^|[\s;&|(])npm ci(?=$|[\s;&|)"'])/.test(l) ||
      (dockerfileInstalls && /uses:\s*docker\/build-push-action@/.test(l)),
  );
const gates = (step) =>
  codeLines(step).some((l) => /node --test scripts\/ci\/lock-age\.node-test\.mjs/.test(l)) &&
  codeLines(step).some((l) => /node scripts\/ci\/lock-age\.mjs --base auto\b/.test(l)) &&
  !codeLines(step).some((l) => /continue-on-error:\s*true/.test(l));
// A step or job that would run after a red gate.
const runsAnyway = (lines) =>
  codeLines(lines).some((l) => /^\s*(- )?if:.*(always\(\)|cancelled\(\)|failure\(\))/.test(l));

test("every npm ci in .github/workflows runs after the lock-age gate", () => {
  const dir = join(ROOT, ".github", "workflows");
  const checked = [];
  for (const file of readdirSync(dir).filter((f) => /\.ya?ml$/.test(f))) {
    const jobs = jobsOf(readFileSync(join(dir, file), "utf8"));
    const gated = (name, seen = new Set()) => {
      const job = jobs.get(name);
      if (!job || seen.has(name)) return false;
      seen.add(name);
      if (job.steps.some(gates)) return true;
      return job.needs.some((n) => gated(n, seen)) && !runsAnyway([job.if]);
    };
    for (const job of jobs.values()) {
      const first = job.steps.findIndex(installs);
      if (first < 0) continue;
      checked.push(`${file}:${job.name}`);
      const gateAt = job.steps.findIndex(gates);
      const ok =
        (gateAt >= 0 && gateAt < first && !runsAnyway(job.steps[first])) ||
        (gateAt < 0 && job.needs.some((n) => gated(n)) && !runsAnyway([job.if]));
      assert.ok(ok, `${file} job ${job.name} runs npm ci without the lock-age gate ahead of it`);
    }
  }
  assert.ok(checked.length > 0, "found no job that runs npm ci: the scan is broken");
});

test("no composite action runs npm ci (the gate is wired per job)", () => {
  const dir = join(ROOT, ".github", "actions");
  if (!existsSync(dir)) return;
  for (const name of readdirSync(dir)) {
    for (const file of ["action.yml", "action.yaml"]) {
      const path = join(dir, name, file);
      if (existsSync(path)) {
        assert.ok(!installs(readFileSync(path, "utf8").split(/\r?\n/)), `${path} runs npm ci`);
      }
    }
  }
});
