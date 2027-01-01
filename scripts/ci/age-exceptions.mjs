// Written exceptions to the 7-day age gates (MR-3047): one parser and one set of rules
// for crate-age.mjs and action-age.mjs. An exception lets in a security fix that is
// younger than 7 days, and nothing else.
//
// The file is a JSON list of objects. Each has the gate's key fields (crate-age: name and
// version; action-age: repo and sha) and these four, and no other field:
//   advisory  the advisory the fix is for (RUSTSEC-YYYY-NNNN, GHSA-xxxx-xxxx-xxxx or
//             CVE-YYYY-NNNN, as the gate allows): exceptions are for security fixes only
//   reviewer  who approved it
//   reason    why it cannot wait
//   until     YYYY-MM-DD, the first day (UTC) on which it no longer works; at most 14 days
//             after the item was published
//
// The run fails when the file cannot be read or is malformed, and for an entry that has
// ended, that the lock (or the workflows) no longer has, whose item the gate cannot
// confirm (UNKNOWN or YANKED), or that ends more than 14 days after the item was
// published. So the list cannot grow stale: an entry lives at most 14 days.
// An entry for an item that is 7 days old by now is noted, and still counts until it ends.
//
// Nothing from the file is printed but the key fields as the gate shows them, and `until`
// once it is valid. An error names the entry by its number and the field by its name.

import { existsSync, readFileSync } from "node:fs";

import { GateError } from "./lock-age.mjs";

export const EXCEPTION_DAYS = 14;
const DAY_MS = 24 * 60 * 60 * 1000;
const COMMON = ["advisory", "reviewer", "reason", "until"];

// Advisory ids: RUSTSEC for crates, GHSA and CVE for both.
export const RUST_ADVISORY = /^(RUSTSEC-\d{4}-\d{4}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,})$/;
export const GH_ADVISORY = /^(GHSA(-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,})$/;

/** 00:00 UTC of a calendar day as YYYY-MM-DD. NaN: not one (Date.parse takes 02-30). */
export function startOf(day) {
  if (typeof day !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return NaN;
  const at = Date.parse(`${day}T00:00:00.000Z`);
  return Number.isFinite(at) && new Date(at).toISOString().startsWith(day) ? at : NaN;
}

/**
 * The exceptions in `path` ([] when there is no such file), each checked against `spec`:
 *   label     the file's name as printed
 *   keys      { field: [valid(value) -> bool, "what it must be"] } for the key fields
 *   advisory  the RegExp an advisory id must match, and `advisoryWhat` its description
 *   keyOf     entry -> the key the gate looks items up by
 * A file that is not a list, an entry with a missing, extra or invalid field, or two entries
 * with one key: GateError, quoting nothing from the file.
 */
export function readExceptions(path, spec) {
  if (!existsSync(path)) return [];
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    throw new GateError(`could not read ${spec.label} (${String(err?.code ?? "error")})`);
  }
  return parseExceptions(text, spec);
}

export function parseExceptions(text, spec) {
  let list;
  try {
    list = JSON.parse(text);
  } catch {
    throw new GateError(`${spec.label} is not valid JSON`);
  }
  if (!Array.isArray(list)) throw new GateError(`${spec.label} is not a list`);
  const fields = [...Object.keys(spec.keys), ...COMMON];
  const rules = {
    ...spec.keys,
    advisory: [(v) => spec.advisory.test(v), spec.advisoryWhat],
    reviewer: [(v) => v.trim() !== "", "a name"],
    reason: [(v) => v.trim() !== "", "a reason"],
    until: [(v) => Number.isFinite(startOf(v)), "a day as YYYY-MM-DD"],
  };
  const seen = new Set();
  for (const [i, entry] of list.entries()) {
    const which = `${spec.label} entry ${i + 1}`;
    const isObject = entry !== null && typeof entry === "object" && !Array.isArray(entry);
    if (!isObject || Object.keys(entry).sort().join() !== [...fields].sort().join()) {
      throw new GateError(`${which} needs exactly these fields: ${fields.join(", ")}`);
    }
    for (const field of fields) {
      const [valid, what] = rules[field];
      if (typeof entry[field] !== "string" || !valid(entry[field])) {
        throw new GateError(`${which}: "${field}" is not ${what}`);
      }
    }
    const key = spec.keyOf(entry);
    if (seen.has(key)) throw new GateError(`${which} is for an item that an earlier entry has`);
    seen.add(key);
  }
  return list;
}

/**
 * Which exceptions count, and which fail the run.
 *   now      ms since the epoch
 *   keyOf    entry -> key; shownOf: entry -> its key fields as printed
 *   present  key -> whether the lock (or the workflows) has the item at all
 *   dated    key -> the gate's result for the item ({ status, published }), or undefined
 *            when it was not looked up; status is "ok", "young", "unknown" or "yanked"
 * letIn: key -> until, of the exceptions that count. problems: one line for each that
 * fails the run. notes: lines that only inform.
 */
export function judgeExceptions(exceptions, { now, keyOf, shownOf, present, dated }) {
  const letIn = new Map();
  const problems = [];
  const notes = [];
  for (const exception of exceptions) {
    const key = keyOf(exception);
    const until = startOf(exception.until);
    const line = `exception for ${shownOf(exception)} until ${exception.until}`;
    const result = dated(key);
    if (until <= now) {
      problems.push(`${line}: it has ended, remove it`);
    } else if (!present(key)) {
      problems.push(`${line}: nothing here has that item any more, remove it`);
    } else if (!result || (result.status !== "ok" && result.status !== "young")) {
      const status = result ? result.status.toUpperCase() : "not looked up";
      problems.push(`${line}: the gate cannot confirm that item (${status})`);
    } else if (until > Date.parse(result.published) + EXCEPTION_DAYS * DAY_MS) {
      problems.push(`${line}: it ends more than ${EXCEPTION_DAYS} days after the item was published`);
    } else {
      letIn.set(key, exception.until);
      if (result.status === "ok") notes.push(`${line}: the item is old enough by now, remove it`);
    }
  }
  return { letIn, problems, notes };
}
