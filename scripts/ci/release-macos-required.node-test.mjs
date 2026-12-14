// MR-2429: every release carries the Mac DMG (owner decision 2026-12-14), also once the Mac App
// Store app is live, and a skipped or failed macOS build is never a complete release:
//   node --test scripts/ci/release-macos-required.node-test.mjs [--test-name-pattern ...]
// Run on every PR by scripts/ci/verify-release-updater-signatures.tests.sh (tests.yml). Nothing is
// installed and nothing is downloaded. It does not only look for words in release.yml: it evaluates
// the jobs' own `if:` expressions for every result a job can have, and runs the release job's own
// shell steps (the guard, and the asset check on a made-up release folder).
// RELEASE_YML names another copy of the file (to show these tests failing on an older one).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const FILE =
  process.env.RELEASE_YML ||
  fileURLToPath(new URL("../../.github/workflows/release.yml", import.meta.url));
const yml = readFileSync(FILE, "utf8").replace(/\r\n/g, "\n").split("\n");

const tmp = mkdtempSync(join(tmpdir(), "release-macos-"));
after(() => rmSync(tmp, { recursive: true, force: true }));

const indent = (line) => line.length - line.trimStart().length;
const blank = (line) => /^\s*(#.*)?$/.test(line);

/** The lines of the block that starts at `at` (its own line first), up to the next line indented as it or less. */
function block(lines, at) {
  const own = indent(lines[at]);
  let end = at + 1;
  while (end < lines.length && (blank(lines[end]) || indent(lines[end]) > own)) end++;
  return lines.slice(at, end);
}
function job(name) {
  const jobs = yml.indexOf("jobs:");
  assert.ok(jobs > 0, "release.yml has no jobs:");
  const at = yml.findIndex((line, i) => i > jobs && line === `  ${name}:`);
  return at < 0 ? null : block(yml, at);
}
/** A key of a job (indent 4) or of a step (indent 8): its value, folded or literal text included; null if absent. */
function key(lines, name, spaces) {
  const at = lines.findIndex((line) => line.startsWith(`${" ".repeat(spaces)}${name}:`));
  if (at < 0) return null;
  const first = lines[at].slice(spaces + name.length + 1).trim();
  if (!/^[|>][+-]?$/.test(first)) return first.replace(/\s+#.*$/, "");
  const body = block(lines, at).slice(1);
  const own = Math.min(...body.filter((line) => line.trim() !== "").map(indent));
  return body.map((line) => line.slice(own)).join("\n");
}
function steps(lines) {
  const at = lines.indexOf("    steps:");
  const out = [];
  for (let i = at + 1; i < lines.length; i++) {
    // "      - name: X" read as a key of the step, at indent 8
    if (lines[i].startsWith("      - ")) out.push([lines[i].replace("      - ", "        ")]);
    else if (out.length > 0) out.at(-1).push(lines[i]);
  }
  return out;
}
const needsOf = (lines) =>
  (key(lines, "needs", 4) ?? "").replace(/[[\]]/g, "").split(",").map((n) => n.trim()).filter(Boolean);
const stepNamed = (lines, re) => {
  const found = steps(lines).filter((s) => re.test(key(s, "name", 8) ?? ""));
  assert.equal(found.length, 1, `steps named ${re}: ${found.length}, expected one`);
  return found[0];
};

/** A job-level `if:` as GitHub evaluates it, for the given `needs` context. Only the forms used here. */
function evaluate(expression, needs) {
  if (expression === null) return Object.values(needs).every((n) => n.result === "success"); // the default: success()
  const value = expression
    .replace(/^\$\{\{|\}\}$/g, "")
    .replace(/'((?:[^']|'')*)'/g, (_, s) => JSON.stringify(s.replace(/''/g, "'")))
    .replace(/needs\.([\w-]+)\.result/g, (_, n) => JSON.stringify(needs[n]?.result ?? ""))
    .replace(/needs\.([\w-]+)\.outputs\.([\w-]+)/g, (_, n, o) => JSON.stringify(needs[n]?.outputs?.[o] ?? ""))
    .replace(/\balways\(\)/g, "true")
    .replace(/==/g, "===")
    .replace(/!=/g, "!==");
  assert.match(value, /^(?:"[\w-]*"|true|false|[\s()!]|===|!==|&&|\|\|)+$/, `cannot evaluate: ${expression}`);
  return Boolean(new Function(`return (${value});`)());
}
const RESULTS = ["success", "failure", "cancelled", "skipped"];
/** Every needed job green; the Mac App Store lookup (if release.yml still has one) says `live`. */
const green = (lines, live) =>
  Object.fromEntries(needsOf(lines).map((n) => [n, { result: "success", outputs: { live: String(live) } }]));

function bash(script, cwd, env = {}) {
  const run = spawnSync("bash", ["-c", script], { cwd, env: { ...process.env, ...env }, encoding: "utf8" });
  assert.equal(run.error, undefined, `bash: ${run.error}`);
  return { code: run.status, out: `${run.stdout}${run.stderr}` };
}

const build = job("build-macos");
const release = job("release");

test("release.yml builds the Mac DMG whether or not the Mac App Store app is live", () => {
  assert.ok(build, "no build-macos job");
  for (const live of [false, true]) {
    assert.equal(
      evaluate(key(build, "if", 4), green(build, live)),
      true,
      `build-macos is skipped when the Mac App Store app is ${live ? "" : "not "}live`,
    );
  }
  assert.equal(key(build, "continue-on-error", 4), null, "build-macos has continue-on-error: a failed build would pass");
});

test("build-macos depends on the test suite and the approval only", () => {
  assert.deepEqual(needsOf(build).sort(), ["approve", "test"]);
});

test("the release job starts only if build-macos succeeded", () => {
  assert.ok(needsOf(release).includes("build-macos"), "release does not need build-macos");
  for (const live of [false, true]) {
    for (const result of RESULTS) {
      const needs = green(release, live);
      needs["build-macos"].result = result;
      assert.equal(
        evaluate(key(release, "if", 4), needs),
        result === "success",
        `build-macos ${result}, Mac App Store app ${live ? "" : "not "}live`,
      );
    }
  }
});

test("the release job's guard step refuses every build-macos result but success", () => {
  const guard = steps(release)[0];
  assert.match(key(guard, "name", 8), /every platform build/, "the guard is not the release job's first step");
  assert.equal(key(guard, "if", 8), null, "the guard has an if:");
  assert.equal(key(guard, "continue-on-error", 8), null, "the guard has continue-on-error");
  // Its env, with every needed job green; the store lookup's output, if it still reads one, is `live`.
  const names = block(guard, guard.findIndex((line) => line === "        env:")).slice(1);
  const env = (macos, live) =>
    Object.fromEntries(
      names
        .map((line) => line.trim().match(/^(\w+): \$\{\{ needs\.([\w-]+)\.(result|outputs\.\w+) \}\}$/))
        .filter(Boolean)
        .map(([, name, from, what]) => [
          name,
          what !== "result" ? String(live) : from === "build-macos" ? macos : "success",
        ]),
    );
  assert.ok("MACOS_RESULT" in env("success", false), "the guard does not read build-macos's result");
  for (const live of [false, true]) {
    for (const result of [...RESULTS, ""]) {
      const { code, out } = bash(key(guard, "run", 8), tmp, env(result, live));
      const what = `build-macos '${result}', Mac App Store app ${live ? "" : "not "}live: exit ${code}\n${out}`;
      if (result === "success") assert.equal(code, 0, what);
      else {
        assert.notEqual(code, 0, what);
        assert.match(out, /::error::build-macos result=/, what);
      }
    }
  }
});

test("both macOS downloads are unconditional", () => {
  for (const label of ["arm64", "x64"]) {
    const step = stepNamed(release, new RegExp(`^Download macOS ${label} artifacts$`));
    assert.equal(key(step, "if", 8), null, `${label}: the download has an if:`);
    assert.equal(key(step, "continue-on-error", 8), null, `${label}: the download has continue-on-error`);
    assert.ok(step.includes(`          name: birdo-vpn-macos-${label}`), `${label}: wrong artifact`);
  }
});

test("the asset check refuses a release folder without both Mac builds and their DMGs, or without Windows", () => {
  const step = stepNamed(release, /^Verify updater can still resolve each installer$/);
  assert.equal(key(step, "if", 8), null);
  assert.equal(key(step, "continue-on-error", 8), null);
  const files = {
    windows: ["BirdoVPN_9.9.9_Windows_x64-setup.exe", "BirdoVPN_9.9.9_Windows_x64-setup.exe.sig"],
    linux: ["BirdoVPN_9.9.9_Linux_amd64.deb"],
    "macos-arm64": [
      "dmg/BirdoVPN_9.9.9_macOS_aarch64.dmg",
      "macos/BirdoVPN-macos-arm64.app.tar.gz",
      "macos/BirdoVPN-macos-arm64.app.tar.gz.sig",
    ],
    "macos-x64": [
      "dmg/BirdoVPN_9.9.9_macOS_x64.dmg",
      "macos/BirdoVPN-macos-x64.app.tar.gz",
      "macos/BirdoVPN-macos-x64.app.tar.gz.sig",
    ],
  };
  let n = 0;
  const check = (drop) => {
    const root = join(tmp, `release-${n++}`);
    for (const [dir, names] of Object.entries(files)) {
      for (const name of names) {
        const path = `${dir}/${name}`;
        if (drop.some((d) => path === d || path.startsWith(`${d}/`))) continue;
        const to = join(root, "release-files", path);
        mkdirSync(dirname(to), { recursive: true });
        writeFileSync(to, "x");
      }
    }
    return bash(key(step, "run", 8), root);
  };
  const whole = check([]);
  assert.equal(whole.code, 0, `the complete release folder must pass: ${whole.out}`);
  const noFolder = (label) => `::error::no release-files/macos-${label} - the release has no macOS ${label} build`;
  const noDmg = (label) => `::error::expected exactly one Mac .dmg in release-files/macos-${label}, found 0`;
  for (const [drop, errors] of [
    [["macos-arm64", "macos-x64"], [noFolder("arm64"), noFolder("x64"), noDmg("arm64"), noDmg("x64")]],
    [["macos-arm64"], [noFolder("arm64"), noDmg("arm64")]],
    [["macos-x64"], [noFolder("x64"), noDmg("x64")]],
    [["macos-arm64/dmg"], [noDmg("arm64")]],
    [["macos-x64/dmg"], [noDmg("x64")]],
    [["macos-x64/macos"], ["::error::no macOS x64 installer"]],
    [["windows"], ["::error::no release-files/windows - the release has no Windows NSIS build"]],
  ]) {
    const { code, out } = check(drop);
    assert.notEqual(code, 0, `without ${drop.join(" and ")} it passed: ${out}`);
    for (const error of errors) assert.ok(out.includes(error), `without ${drop.join(" and ")}, no "${error}" in: ${out}`);
  }
});

test("the GitHub Release uploads both macOS folders", () => {
  const step = stepNamed(release, /^Create GitHub Release$/);
  for (const label of ["arm64", "x64"]) {
    assert.ok(step.includes(`            release-files/macos-${label}/**/*`), `macos-${label} is not uploaded`);
  }
});
