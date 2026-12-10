// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

package io.github.sebastienrousseau.tunnelward.receipt;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * Tunnelward connector-signed answers, verified offline (ADR 0023).
 *
 * <p>A connector with an {@code [answers]} key answers each {@code tools/call} it holds whole with
 * a {@code tw-answer} header: {@code <payload>.<signature>}, both unpadded base64url, the shape of
 * a receipt under its own label. The payload names the SHA-256 of the request body the connector
 * got and of the answer body it sent; the agent hashes what it sent and what it got, so a gateway
 * that changed either is caught, having no connector key.
 *
 * <p>JDK 25 or later, nothing else. As for receipts, {@link #verify} returns the payload as JSON
 * text and reads the fields it checks itself, from the compact JSON the connector writes, where a
 * quote inside a string is always escaped. Get the connector's answer key from the server's owner,
 * never from the gateway.
 */
public final class TunnelwardAnswer {
  /** What a token signature covers, before the payload. */
  private static final byte[] LABEL = "tunnelward answer v1\0".getBytes(StandardCharsets.US_ASCII);
  /** Longest token read, in characters. */
  private static final int MAX_LEN = 16 * 1024;
  private static final BigInteger U64_MAX = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
  private static final Pattern VERSION = number("v");
  private static final Pattern ISSUED = number("issued");
  private static final Pattern STATUS = number("status");
  private static final Pattern KEY = string("key");
  private static final Pattern REQUEST_DIGEST = string("request_digest");
  private static final Pattern ANSWER_DIGEST = string("answer_digest");
  private static final Pattern REQUEST_ID = Pattern.compile("[{,]\"request_id\":");
  private static final Pattern REQUEST_ID_VALUE =
      Pattern.compile("[{,]\"request_id\":(null|\"[^\"\\\\]*\")[,}]");

  private TunnelwardAnswer() {}

  /** Why a token does not verify, as {@code tunnelward answer verify} says. */
  public enum Kind {
    /** Not two base64url parts, or too long. */
    MALFORMED("not an answer token"),
    /** The signature does not verify under the key. */
    SIGNATURE("the signature does not verify under the connector's key"),
    /** The payload is not a token of a known version. */
    PAYLOAD("not an answer token of a known version"),
    /** Signed by a key other than the one given. */
    KEY("signed by another key"),
    /** The request body is not the one the connector got. */
    REQUEST("the request is not the one the connector got"),
    /** The answer body is not the one the connector sent. */
    ANSWER("the answer is not the one the connector sent");

    private final String message;

    Kind(String message) {
      this.message = message;
    }
  }

  /** A token that did not verify. */
  public static final class InvalidAnswerException extends Exception {
    private static final long serialVersionUID = 1L;
    private final Kind kind;

    InvalidAnswerException(Kind kind) {
      super(kind.message);
      this.kind = kind;
    }

    /** Why. */
    public Kind kind() {
      return kind;
    }
  }

  private static Pattern number(String name) {
    return Pattern.compile("[{,]\"" + name + "\":([0-9]+)[,}]");
  }

  private static Pattern string(String name) {
    return Pattern.compile("[{,]\"" + name + "\":\"([^\"\\\\]*)\"[,}]");
  }

  /**
   * The payload of {@code token} (a {@code tw-answer} header), as JSON, if {@code publicKey} (the
   * connector's composite answer key, 1,984 bytes) signed it over exactly {@code request}, the body
   * the agent sent, and {@code answer}, the body it got.
   *
   * @throws InvalidAnswerException when it did not, with the reason
   * @throws GeneralSecurityException when the JDK lacks Ed25519, ML-DSA or SHA-256
   */
  public static String verify(byte[] publicKey, String token, byte[] request, byte[] answer)
      throws InvalidAnswerException, GeneralSecurityException {
    String json = signedPayload(publicKey, token);
    if (!TunnelwardReceipt.keyId(publicKey).equals(TunnelwardReceipt.group(KEY, json))) {
      throw new InvalidAnswerException(Kind.KEY);
    }
    if (!sha256(request).equals(TunnelwardReceipt.group(REQUEST_DIGEST, json))) {
      throw new InvalidAnswerException(Kind.REQUEST);
    }
    if (!sha256(answer).equals(TunnelwardReceipt.group(ANSWER_DIGEST, json))) {
      throw new InvalidAnswerException(Kind.ANSWER);
    }
    return json;
  }

  /** The payload of {@code token} as JSON, if {@code publicKey} signed it and it is well formed. */
  private static String signedPayload(byte[] publicKey, String token)
      throws InvalidAnswerException, GeneralSecurityException {
    String trimmed = token.strip();
    int dot = trimmed.indexOf('.');
    if (trimmed.length() > MAX_LEN || dot < 0) {
      throw new InvalidAnswerException(Kind.MALFORMED);
    }
    byte[] payload = TunnelwardReceipt.decodeBase64url(trimmed.substring(0, dot));
    byte[] signature = TunnelwardReceipt.decodeBase64url(trimmed.substring(dot + 1));
    if (payload == null || signature == null) {
      throw new InvalidAnswerException(Kind.MALFORMED);
    }
    if (!TunnelwardReceipt.compositeVerify(
        publicKey, TunnelwardReceipt.concat(LABEL, payload), signature)) {
      throw new InvalidAnswerException(Kind.SIGNATURE);
    }
    String json = new String(payload, StandardCharsets.UTF_8);
    if (!wellFormed(json)) {
      throw new InvalidAnswerException(Kind.PAYLOAD);
    }
    return json;
  }

  /** Whether {@code json} has every field of a version 1 token, of its type. */
  private static boolean wellFormed(String json) {
    return json.startsWith("{")
        && json.endsWith("}")
        && "1".equals(TunnelwardReceipt.group(VERSION, json))
        && within(TunnelwardReceipt.group(ISSUED, json), U64_MAX)
        && within(TunnelwardReceipt.group(STATUS, json), BigInteger.valueOf(65535))
        && TunnelwardReceipt.group(KEY, json) != null
        && TunnelwardReceipt.group(REQUEST_DIGEST, json) != null
        && TunnelwardReceipt.group(ANSWER_DIGEST, json) != null
        && (!REQUEST_ID.matcher(json).find() || REQUEST_ID_VALUE.matcher(json).find());
  }

  private static boolean within(String digits, BigInteger max) {
    return digits != null && new BigInteger(digits).compareTo(max) <= 0;
  }

  private static String sha256(byte[] bytes) throws GeneralSecurityException {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
  }
}
