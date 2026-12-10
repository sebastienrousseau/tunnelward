// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

// Line coverage of the TypeScript SDK from Node's own V8 coverage
// (NODE_V8_COVERAGE), for scripts/sdk-coverage.sh: no third-party tool.
//
//   node scripts/v8-lines.mjs <coverage dir> <source root> [--list]
//
// V8 reports, per function, nested byte ranges and how often each ran.
// A line's count is that of the innermost range holding its first
// character; a line is covered when any run counted it. Node strips
// TypeScript types by replacing them with spaces, so offsets in the
// stripped script are offsets in the .ts file. Lines that are blank, a
// comment, or only closing punctuation are not counted. Test code is
// left out, as on the Rust side: the interop drivers (interop.ts) and
// the unit tests (*.test.ts). Prints "<package> <covered> <lines>" per
// package (the folder under the root), and with --list each line not
// covered. A .ts file no run loaded counts with every line uncovered.

import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const [dir, given, flag] = process.argv.slice(2);
if (!dir || !given) {
  console.error("usage: node scripts/v8-lines.mjs <coverage dir> <source root> [--list]");
  process.exit(2);
}
// V8 names scripts by absolute path; so must the sources walked.
const root = resolve(given);

/** Every range V8 reported, by file path, from every run. */
function rangesByFile() {
  const files = new Map();
  for (const name of readdirSync(dir).filter((n) => n.endsWith(".json"))) {
    for (const script of JSON.parse(readFileSync(join(dir, name), "utf8")).result) {
      if (!script.url.startsWith("file:")) continue;
      const path = fileURLToPath(script.url);
      const rel = relative(root, path);
      if (rel.startsWith("..")) continue;
      const runs = files.get(path) ?? [];
      runs.push(script.functions.flatMap((f) => f.ranges));
      files.set(path, runs);
    }
  }
  return files;
}

/** Whether `text`, one line, is code a test can run. */
function isCode(text) {
  const t = text.trim();
  return !(t === "" || t.startsWith("//") || t.startsWith("/*") || t.startsWith("*") || /^[)\]}>;,]+$/.test(t));
}

/** The count of the innermost range in `ranges` holding `offset`. */
function countAt(ranges, offset) {
  let best;
  for (const r of ranges) {
    const inside = r.startOffset <= offset && offset < r.endOffset;
    if (inside && (!best || r.endOffset - r.startOffset <= best.endOffset - best.startOffset)) best = r;
  }
  return best ? best.count : 0;
}

/** The lines of `path`, each with whether any run covered it. */
function lines(path, runs) {
  const source = readFileSync(path, "utf8");
  const out = [];
  let offset = 0;
  source.split("\n").forEach((text, i) => {
    if (isCode(text)) {
      const first = offset + text.search(/\S/);
      out.push({ line: i + 1, text, covered: runs.some((r) => countAt(r, first) > 0) });
    }
    offset += text.length + 1;
  });
  return out;
}

/** Whether `name` is test code. */
const isTest = (name) => name === "interop.ts" || name.endsWith(".test.ts");

/** Every .ts file under `at`, test code left out. */
function sources(at) {
  return readdirSync(at, { withFileTypes: true }).flatMap((e) => {
    const path = join(at, e.name);
    if (e.isDirectory()) return e.name === "node_modules" ? [] : sources(path);
    return e.name.endsWith(".ts") && !isTest(e.name) ? [path] : [];
  });
}

const ran = rangesByFile();
const packages = new Map();
for (const path of sources(root)) {
  const runs = ran.get(path) ?? [];
  const pkg = relative(root, path).split(sep)[0];
  const counted = lines(path, runs);
  const sum = packages.get(pkg) ?? { covered: 0, lines: 0 };
  sum.covered += counted.filter((l) => l.covered).length;
  sum.lines += counted.length;
  packages.set(pkg, sum);
  if (flag === "--list") {
    for (const l of counted.filter((l) => !l.covered)) {
      console.log(`${relative(root, path)}:${l.line}: ${l.text.trim()}`);
    }
  }
}
for (const [pkg, { covered, lines: n }] of [...packages].sort()) console.log(`${pkg} ${covered} ${n}`);
