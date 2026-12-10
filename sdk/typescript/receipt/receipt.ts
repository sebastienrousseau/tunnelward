// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

// Tunnelward signed call receipts, verified offline (ADR 0008).
//
// A gateway with `receipts = true` answers every call with a
// `tw-receipt` header: `<payload>.<signature>`, both unpadded
// base64url. The payload is JSON naming the request, the caller as the
// gateway knew it, the calls with their argument digests, the decision
// and the status. The signature is composite (ADR 0007): Ed25519 then
// ML-DSA-65 (FIPS 204), each over the same labelled message, and both
// must verify, so neither a classical nor a quantum attacker alone can
// forge one.
//
// Node 24.7 or later, nothing else: node:crypto has Ed25519, ML-DSA-65
// and SHA-256. Get the gateway's receipt key (the `.pub` file beside
// its signing key) from its operator, not from the answer.

import { createHash, createPublicKey, verify } from "node:crypto";

/** One MCP call a receipt names. */
export interface ReceiptCall {
  method: string;
  tool?: string;
  /** SHA-256 of the call's arguments, as JSON with sorted keys, in hex. */
  arguments?: string;
}

/** What a receipt says, as the gateway signed it. */
export interface Receipt {
  v: 1;
  /** When it was signed, in milliseconds since 1970. */
  issued: number;
  /** The signing key's id: the first 16 hex digits of its SHA-256. */
  key: string;
  request_id: string;
  method: string;
  host?: string;
  path: string;
  client_id?: string;
  provider?: string;
  evidence: string;
  mismatches?: string[];
  calls?: ReceiptCall[];
  request_digest?: string;
  /** `forwarded`, `refused` or `answered`. */
  decision: string;
  error?: string;
  status: number;
}

/** Why a receipt does not verify, as `tunnelward receipt verify` says. */
export type ReceiptErrorKind = "malformed" | "signature" | "payload" | "key";

export class ReceiptError extends Error {
  readonly kind: ReceiptErrorKind;

  constructor(kind: ReceiptErrorKind) {
    super(
      {
        malformed: "not a receipt",
        signature: "the signature does not verify",
        payload: "the payload is not a version 1 receipt",
        key: "signed by another key",
      }[kind],
    );
    this.kind = kind;
    this.name = "ReceiptError";
  }
}

/** What a receipt signature covers, before the payload. */
const LABEL = Buffer.from("tunnelward receipt v1\0");
/** What each composite component signs, before the message. */
const DOMAIN = Buffer.from("tunnelward composite ML-DSA-65+Ed25519 v1\0");
/** Longest receipt read, in characters. */
const MAX_LEN = 64 * 1024;
const ED25519_PUBLIC = 32;
const ED25519_SIGNATURE = 64;
const ML_DSA_65_PUBLIC = 1952;
const ML_DSA_65_SIGNATURE = 3309;
/** SubjectPublicKeyInfo prefixes (RFC 8410; FIPS 204 OID 2.16.840.1.101.3.4.3.18). */
const ED25519_SPKI = Buffer.from("302a300506032b6570032100", "hex");
const ML_DSA_65_SPKI = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");

/** Unpadded base64url, strictly: `null` for anything else. Shared with answer.ts. */
export function fromBase64url(text: string): Buffer | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    return null;
  }
  return Buffer.from(text, "base64url");
}

/** The key id `tunnelward` writes in receipts for `publicKey`. */
export function keyId(publicKey: Uint8Array): string {
  return createHash("sha256").update(publicKey).digest("hex").slice(0, 16);
}

/** Whether `signature` is a composite signature over `message` by `publicKey`. Shared with answer.ts. */
export function compositeVerify(publicKey: Uint8Array, message: Buffer, signature: Buffer): boolean {
  if (publicKey.length !== ED25519_PUBLIC + ML_DSA_65_PUBLIC || signature.length !== ED25519_SIGNATURE + ML_DSA_65_SIGNATURE) {
    return false;
  }
  const labelled = Buffer.concat([DOMAIN, message]);
  const spki = (prefix: Buffer, key: Uint8Array) =>
    createPublicKey({ key: Buffer.concat([prefix, key]), format: "der", type: "spki" });
  try {
    const ed = verify(null, labelled, spki(ED25519_SPKI, publicKey.subarray(0, ED25519_PUBLIC)), signature.subarray(0, ED25519_SIGNATURE));
    const ml = verify(null, labelled, spki(ML_DSA_65_SPKI, publicKey.subarray(ED25519_PUBLIC)), signature.subarray(ED25519_SIGNATURE));
    return ed && ml;
  } catch {
    // A key node:crypto cannot read is not the key that signed.
    return false;
  }
}

/**
 * The receipt in `text`, if `publicKey` (the gateway's composite receipt
 * key, 1,984 bytes) signed it. Throws a {@link ReceiptError} otherwise.
 */
export function verifyReceipt(publicKey: Uint8Array, text: string): Receipt {
  const trimmed = text.trim();
  const dot = trimmed.indexOf(".");
  if (trimmed.length > MAX_LEN || dot < 0) {
    throw new ReceiptError("malformed");
  }
  const payload = fromBase64url(trimmed.slice(0, dot));
  const signature = fromBase64url(trimmed.slice(dot + 1));
  if (payload === null || signature === null) {
    throw new ReceiptError("malformed");
  }
  if (!compositeVerify(publicKey, Buffer.concat([LABEL, payload]), signature)) {
    throw new ReceiptError("signature");
  }
  let receipt: unknown;
  try {
    receipt = JSON.parse(payload.toString("utf8"));
  } catch {
    throw new ReceiptError("payload");
  }
  if (typeof receipt !== "object" || receipt === null || Array.isArray(receipt) || (receipt as Receipt).v !== 1) {
    throw new ReceiptError("payload");
  }
  if ((receipt as Receipt).key !== keyId(publicKey)) {
    throw new ReceiptError("key");
  }
  return receipt as Receipt;
}
