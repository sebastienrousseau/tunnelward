// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

// Tunnelward connector-signed answers, verified offline (ADR 0023).
//
// A connector with an `[answers]` key answers each `tools/call` it holds
// whole with a `tw-answer` header: `<payload>.<signature>`, both unpadded
// base64url, the shape of a receipt under its own label. The payload
// names the SHA-256 of the request body the connector got and of the
// answer body it sent; the agent hashes what it sent and what it got, so
// a gateway that changed either is caught, having no connector key.
//
// Node 24.7 or later, nothing else. Get the connector's answer key (the
// `.pub` file beside it) from the server's owner, never from the gateway.

import { createHash } from "node:crypto";
import { compositeVerify, fromBase64url, keyId } from "./receipt.ts";

/** What an answer token says, as the connector signed it. */
export interface Answer {
  v: 1;
  /** When it was signed, in milliseconds since 1970. */
  issued: number;
  /** The connector key's id: the first 16 hex digits of its SHA-256. */
  key: string;
  /** The gateway's id for the request: for correlation, it proves nothing. */
  request_id?: string | null;
  /** SHA-256 of the request body the connector got, in hex. */
  request_digest: string;
  /** SHA-256 of the answer body the connector sent, in hex. */
  answer_digest: string;
  status: number;
}

/** Why a token does not verify, as `tunnelward answer verify` says. */
export type AnswerErrorKind = "malformed" | "signature" | "payload" | "key" | "request" | "answer";

export class AnswerError extends Error {
  readonly kind: AnswerErrorKind;

  constructor(kind: AnswerErrorKind) {
    super(
      {
        malformed: "not an answer token",
        signature: "the signature does not verify under the connector's key",
        payload: "not an answer token of a known version",
        key: "signed by another key",
        request: "the request is not the one the connector got",
        answer: "the answer is not the one the connector sent",
      }[kind],
    );
    this.kind = kind;
    this.name = "AnswerError";
  }
}

/** What a token signature covers, before the payload. */
const LABEL = Buffer.from("tunnelward answer v1\0");
/** Longest token read, in characters. */
const MAX_LEN = 16 * 1024;

function sha256(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function isUint(value: unknown, max: number): boolean {
  return Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= max;
}

/** Whether `payload` has every field of a version 1 token, of its type. */
function isAnswer(payload: unknown): payload is Answer {
  if (typeof payload !== "object" || payload === null) {
    return false;
  }
  const p = payload as Record<string, unknown>;
  const id = p.request_id;
  return (
    p.v === 1 &&
    isUint(p.issued, Number.MAX_SAFE_INTEGER) &&
    typeof p.key === "string" &&
    (id === undefined || id === null || typeof id === "string") &&
    typeof p.request_digest === "string" &&
    typeof p.answer_digest === "string" &&
    isUint(p.status, 65535)
  );
}

/** The payload of `token`, if `publicKey` signed it. */
function signedPayload(publicKey: Uint8Array, token: string): Answer {
  const trimmed = token.trim();
  const dot = trimmed.indexOf(".");
  if (trimmed.length > MAX_LEN || dot < 0) {
    throw new AnswerError("malformed");
  }
  const payload = fromBase64url(trimmed.slice(0, dot));
  const signature = fromBase64url(trimmed.slice(dot + 1));
  if (payload === null || signature === null) {
    throw new AnswerError("malformed");
  }
  if (!compositeVerify(publicKey, Buffer.concat([LABEL, payload]), signature)) {
    throw new AnswerError("signature");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(payload.toString("utf8"));
  } catch {
    throw new AnswerError("payload");
  }
  if (!isAnswer(parsed)) {
    throw new AnswerError("payload");
  }
  return parsed;
}

/**
 * What `token` (a `tw-answer` header) says, if `publicKey` (the connector's
 * composite answer key, 1,984 bytes) signed it over exactly `request`, the
 * body the agent sent, and `answer`, the body it got. Pass the bodies as
 * bytes, or as strings that are their exact UTF-8 text. Throws an
 * {@link AnswerError} otherwise.
 */
export function verifyAnswer(
  publicKey: Uint8Array,
  token: string,
  request: Uint8Array | string,
  answer: Uint8Array | string,
): Answer {
  const said = signedPayload(publicKey, token);
  if (said.key !== keyId(publicKey)) {
    throw new AnswerError("key");
  }
  if (said.request_digest !== sha256(request)) {
    throw new AnswerError("request");
  }
  if (said.answer_digest !== sha256(answer)) {
    throw new AnswerError("answer");
  }
  return said;
}
