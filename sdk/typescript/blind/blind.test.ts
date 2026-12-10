// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

// What the helper refuses, and the browser provider over a stand-in for
// kyberlib-wasm. The round trip against the Rust connector side is
// crates/tw-mcp/tests/sdk_interop.rs. Run: node --test sdk/typescript

import assert from "node:assert/strict";
import { test } from "node:test";
import { openAnswer, sealCall } from "./blind.ts";
import { browserProvider } from "./browser.ts";
import { nodeProvider } from "./node.ts";

const call = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pay", arguments: { to: "x" } } });

test("only one tools/call is sealed", async () => {
  const key = new Uint8Array(1184 + 32);
  for (const body of [
    JSON.stringify([JSON.parse(call)]),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: {} }),
  ]) {
    await assert.rejects(sealCall(body, key, nodeProvider), /seals one tools\/call at a time/, body);
  }
});

test("a key that is not X-Wing's is refused before any encapsulation", async () => {
  let asked = 0;
  const counting = { ...nodeProvider, encapsulate: async (k: Uint8Array) => (asked++, nodeProvider.encapsulate(k)) };
  // Too short, and the right length with ML-KEM coefficients out of range.
  for (const key of [new Uint8Array(32), new Uint8Array(1184 + 32).fill(0xff)]) {
    await assert.rejects(sealCall(call, key, counting), /not an X-Wing public key/);
  }
  assert.equal(asked, 0);
});

test("an answer that is not sealed is refused", async () => {
  const responseKey = { key: new Uint8Array(32) };
  for (const body of [
    JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [] } }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tw_blind: { v: 2, ct: "AA" } } }),
    JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tw_blind: { v: 1 } } }),
  ]) {
    await assert.rejects(openAnswer(body, responseKey), /not a sealed answer/, body);
  }
});

test("the browser provider copies kyberlib's output and frees it", async () => {
  let freed = 0;
  const ciphertext = Uint8Array.of(1, 2);
  const sharedSecret = Uint8Array.of(3);
  const kyberlib = {
    encapsulate: (k: Uint8Array) => {
      assert.deepEqual(k, Uint8Array.of(9));
      return { ciphertext, sharedSecret, free: () => freed++ };
    },
    sha3_256: (d: Uint8Array) => Uint8Array.of(d.length),
  };
  const provider = browserProvider(kyberlib);
  const kex = await provider.encapsulate(Uint8Array.of(9));
  assert.deepEqual(kex, { ciphertext: Uint8Array.of(1, 2), sharedSecret: Uint8Array.of(3) });
  assert.notEqual(kex.ciphertext, ciphertext, "a copy: kyberlib's memory is freed");
  assert.notEqual(kex.sharedSecret, sharedSecret, "a copy too");
  assert.equal(freed, 1);
  assert.deepEqual(await provider.sha3_256(Uint8Array.of(7, 7)), Uint8Array.of(2));
});

test("kyberlib's memory is freed when copying fails", async () => {
  let freed = 0;
  const broken = {
    encapsulate: () => ({
      get ciphertext(): Uint8Array {
        throw new Error("gone");
      },
      sharedSecret: Uint8Array.of(3),
      free: () => freed++,
    }),
    sha3_256: (d: Uint8Array) => d,
  };
  await assert.rejects(browserProvider(broken).encapsulate(Uint8Array.of(9)), /gone/);
  assert.equal(freed, 1);
});
