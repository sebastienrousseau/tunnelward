// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

// Runs axe-core on console pages in headless Chrome, in light and dark
// schemes, and fails on any WCAG 2.2 A or AA violation; then tabs
// through each page and fails unless the skip link comes first and
// every control is reached in order with a visible focus outline.
//
//   node scripts/a11y.mjs <chrome> <axe.min.js> <url>...
//
// Chrome is driven over the DevTools protocol with Node's own WebSocket
// (Node 22 or later), so nothing is installed. The console's CSP allows
// no script; the protocol's setBypassCSP lets axe run in the page
// without changing what the gateway serves.

import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [chrome, axePath, ...urls] = process.argv.slice(2);
if (!chrome || !axePath || urls.length === 0) {
  console.error("usage: node scripts/a11y.mjs <chrome> <axe.min.js> <url>...");
  process.exit(2);
}
const axe = readFileSync(axePath, "utf8");
const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

/** Starts Chrome; its DevTools address, read from what it prints. */
function launch(profile) {
  const child = spawn(chrome, [
    "--headless=new", "--no-first-run", "--no-default-browser-check",
    "--disable-gpu", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
    "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  return new Promise((resolve, reject) => {
    let text = "";
    const timer = setTimeout(() => reject(new Error("Chrome did not start")), 30000);
    child.stderr.on("data", (chunk) => {
      text += chunk;
      const found = text.match(/DevTools listening on (ws:\/\/\S+)/);
      if (found) {
        clearTimeout(timer);
        resolve({ child, browser: found[1] });
      }
    });
    child.on("exit", (code) => reject(new Error(`Chrome exited ${code}: ${text}`)));
  });
}

/** A DevTools session: send(method, params) and waitFor(event). */
function session(url) {
  const socket = new WebSocket(url);
  let next = 0;
  const pending = new Map();
  const waiting = [];
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.id !== undefined && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      message.error ? reject(new Error(message.error.message)) : resolve(message.result);
      return;
    }
    for (const [i, w] of waiting.entries()) {
      if (w.method === message.method && w.sessionId === message.sessionId) {
        waiting.splice(i, 1);
        w.resolve(message.params);
        break;
      }
    }
  };
  const ready = new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = () => reject(new Error("no DevTools connection"));
  });
  const send = (method, params = {}, sessionId) =>
    new Promise((resolve, reject) => {
      const id = ++next;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params, sessionId }));
    });
  const waitFor = (method, sessionId) =>
    new Promise((resolve) => waiting.push({ method, sessionId, resolve }));
  return { ready, send, waitFor, close: () => socket.close() };
}

/** axe's WCAG violations on `url` in `scheme`. */
async function check(cdp, sessionId, url, scheme) {
  const send = (method, params) => cdp.send(method, params, sessionId);
  await send("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-color-scheme", value: scheme }],
  });
  const loaded = cdp.waitFor("Page.loadEventFired", sessionId);
  await send("Page.navigate", { url });
  await loaded;
  await send("Runtime.evaluate", { expression: axe });
  const run = `axe.run(document, { runOnly: { type: "tag", values: ${JSON.stringify(TAGS)} } })
    .then((r) => JSON.stringify({
      passes: r.passes.length,
      violations: r.violations.map((v) => ({ id: v.id, impact: v.impact, help: v.help,
        nodes: v.nodes.map((n) => n.target.join(" ")) })),
      incomplete: r.incomplete.map((v) => ({ id: v.id,
        nodes: v.nodes.map((n) => n.target.join(" ") + ": " + ((n.any[0] || {}).message || "")) })),
    }))`;
  const { result, exceptionDetails } = await send("Runtime.evaluate", {
    expression: run, awaitPromise: true, returnByValue: true,
  });
  if (exceptionDetails) throw new Error(`axe failed on ${url}: ${exceptionDetails.text}`);
  return JSON.parse(result.value);
}

/**
 * The keyboard pass on the page loaded: Tab through it and return what
 * is wrong. The first stop must be the skip link, shown when focused;
 * every focusable element must be reached once, in document order, and
 * show a focus outline.
 */
async function keyboard(cdp, sessionId) {
  const send = (method, params) => cdp.send(method, params, sessionId);
  const value = async (expression) =>
    (await send("Runtime.evaluate", { expression, returnByValue: true })).result.value;
  const focusable = await value(`[...document.querySelectorAll(
    'a[href], input, select, button, [tabindex="0"]')].map((e, i) => (e.dataset.twKey = i, i))`);
  const reached = [];
  const problems = [];
  for (let step = 0; step <= focusable.length; step += 1) {
    for (const type of ["keyDown", "keyUp"]) {
      await send("Input.dispatchKeyEvent", { type, key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
    }
    const at = await value(`(() => { const e = document.activeElement;
      if (!e || e === document.body) return null;
      const s = getComputedStyle(e);
      return { key: Number(e.dataset.twKey), outline: s.outlineStyle !== "none" && s.outlineWidth !== "0px",
        shown: e.getBoundingClientRect().left >= 0, text: (e.textContent || e.name || e.tagName).trim().slice(0, 40) };
    })()`);
    if (!at || reached.includes(at.key)) break;
    reached.push(at.key);
    if (!at.outline) problems.push(`no focus outline on "${at.text}"`);
    if (!at.shown) problems.push(`"${at.text}" is focused off screen`);
    if (step === 0 && at.text !== "Skip to content") problems.push(`the first Tab stop is "${at.text}"`);
  }
  if (JSON.stringify(reached) !== JSON.stringify(focusable)) {
    problems.push(`Tab reached ${JSON.stringify(reached)}, not ${JSON.stringify(focusable)} in order`);
  }
  return { stops: reached.length, problems };
}

const profile = mkdtempSync(join(tmpdir(), "tw-a11y-"));
const { child, browser } = await launch(profile);
let failed = 0;
try {
  const cdp = session(browser);
  await cdp.ready;
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  await cdp.send("Page.enable", {}, sessionId);
  await cdp.send("Page.setBypassCSP", { enabled: true }, sessionId);
  // A desktop width, where every cell of the widest table is on screen
  // and axe can measure its contrast.
  await cdp.send("Emulation.setDeviceMetricsOverride",
    { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false }, sessionId);
  for (const url of urls) {
    const where = `${new URL(url).pathname}${new URL(url).search}`;
    await check(cdp, sessionId, url, "light");
    const keys = await keyboard(cdp, sessionId);
    console.log(`a11y: ${where}: keyboard, ${keys.stops} Tab stops, ${keys.problems.length} problems`);
    for (const p of keys.problems) {
      failed += 1;
      console.log(`  ${p}`);
    }
    for (const scheme of ["light", "dark"]) {
      const got = await check(cdp, sessionId, url, scheme);
      const where = `${new URL(url).pathname}${new URL(url).search} (${scheme})`;
      console.log(`a11y: ${where}: ${got.passes} rules pass, ${got.violations.length} violations` +
        (got.incomplete.length ? `, to review by hand: ${got.incomplete.map((v) => v.id).join(", ")}` : ""));
      for (const v of got.incomplete) console.log(`  review ${v.id}:\n    ${v.nodes.join("\n    ")}`);
      for (const v of got.violations) {
        failed += 1;
        console.log(`  ${v.impact} ${v.id}: ${v.help}\n    ${v.nodes.join("\n    ")}`);
      }
    }
  }
  cdp.close();
} finally {
  const exited = new Promise((resolve) => child.once("exit", resolve));
  child.kill();
  await exited;
  rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}
if (failed > 0) {
  console.error(`a11y: ${failed} WCAG 2.2 A/AA violations or keyboard problems`);
  process.exit(1);
}
console.log("a11y: no WCAG 2.2 A/AA violation, and every page works from the keyboard");
