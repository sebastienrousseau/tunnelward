// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

package io.github.sebastienrousseau.tunnelward.receipt;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Tunnelward signed call receipts, verified offline (ADR 0008).
 *
 * <p>A gateway with {@code receipts = true} answers every call with a
 * {@code tw-receipt} header: {@code <payload>.<signature>}, both unpadded
 * base64url. The payload is JSON naming the request, the caller as the
 * gateway knew it, the calls with their argument digests, the decision and
 * the status. The signature is composite (ADR 0007): Ed25519 then ML-DSA-65
 * (FIPS 204) over the same labelled message, and both must verify.
 *
 * <p>JDK 25 or later, nothing else. The JDK has no JSON parser, so
 * {@link #verify} returns the payload as JSON text for the caller's own JSON
 * library; it reads only the version and the key id itself, from the compact
 * JSON the gateway writes, where a quote inside a string is always escaped.
 */
public final class TunnelwardReceipt {
  /** What a receipt signature covers, before the payload. */
  private static final byte[] LABEL = "tunnelward receipt v1\0".getBytes(StandardCharsets.US_ASCII);
  /** What each composite component signs, before the message. */
  private static final byte[] DOMAIN =
      "tunnelward composite ML-DSA-65+Ed25519 v1\0".getBytes(StandardCharsets.US_ASCII);
  /** Longest receipt read, in characters. */
  private static final int MAX_LEN = 64 * 1024;
  private static final int ED25519_PUBLIC = 32;
  private static final int ED25519_SIGNATURE = 64;
  private static final int ML_DSA_65_PUBLIC = 1952;
  private static final int ML_DSA_65_SIGNATURE = 3309;
  /** SubjectPublicKeyInfo prefixes (RFC 8410; FIPS 204 OID 2.16.840.1.101.3.4.3.18). */
  private static final byte[] ED25519_SPKI = HexFormat.of().parseHex("302a300506032b6570032100");
  private static final byte[] ML_DSA_65_SPKI =
      HexFormat.of().parseHex("308207b2300b0609608648016503040312038207a100");
  private static final Pattern BASE64URL = Pattern.compile("[A-Za-z0-9_-]*");
  private static final Pattern VERSION = Pattern.compile("[{,]\"v\":([0-9]+)[,}]");
  private static final Pattern KEY = Pattern.compile("[{,]\"key\":\"([0-9a-f]*)\"[,}]");

  private TunnelwardReceipt() {}

  /** Why a receipt does not verify, as {@code tunnelward receipt verify} says. */
  public enum Kind {
    /** Not two base64url parts, or too long. */
    MALFORMED("not a receipt"),
    /** The signature does not verify under the key. */
    SIGNATURE("the signature does not verify"),
    /** The payload is not a version 1 receipt. */
    PAYLOAD("the payload is not a version 1 receipt"),
    /** Signed by a key other than the one given. */
    KEY("signed by another key");

    private final String message;

    Kind(String message) {
      this.message = message;
    }
  }

  /** A receipt that did not verify. */
  public static final class InvalidReceiptException extends Exception {
    private static final long serialVersionUID = 1L;
    private final Kind kind;

    InvalidReceiptException(Kind kind) {
      super(kind.message);
      this.kind = kind;
    }

    /** Why. */
    public Kind kind() {
      return kind;
    }
  }

  /** The key id a gateway writes in receipts: the first 16 hex digits of the key's SHA-256. */
  public static String keyId(byte[] publicKey) throws GeneralSecurityException {
    byte[] digest = MessageDigest.getInstance("SHA-256").digest(publicKey);
    return HexFormat.of().formatHex(digest).substring(0, 16);
  }

  /**
   * The payload of the receipt in {@code text}, as JSON, if {@code publicKey} (the gateway's
   * composite receipt key, 1,984 bytes) signed it.
   *
   * @throws InvalidReceiptException when it did not, with the reason
   * @throws GeneralSecurityException when the JDK lacks Ed25519, ML-DSA or SHA-256
   */
  public static String verify(byte[] publicKey, String text)
      throws InvalidReceiptException, GeneralSecurityException {
    String trimmed = text.strip();
    int dot = trimmed.indexOf('.');
    if (trimmed.length() > MAX_LEN || dot < 0) {
      throw new InvalidReceiptException(Kind.MALFORMED);
    }
    byte[] payload = fromBase64url(trimmed.substring(0, dot));
    byte[] signature = fromBase64url(trimmed.substring(dot + 1));
    if (!compositeVerify(publicKey, concat(LABEL, payload), signature)) {
      throw new InvalidReceiptException(Kind.SIGNATURE);
    }
    String json = new String(payload, StandardCharsets.UTF_8);
    if (!json.startsWith("{") || !json.endsWith("}") || !"1".equals(group(VERSION, json))) {
      throw new InvalidReceiptException(Kind.PAYLOAD);
    }
    if (!keyId(publicKey).equals(group(KEY, json))) {
      throw new InvalidReceiptException(Kind.KEY);
    }
    return json;
  }

  private static byte[] fromBase64url(String text) throws InvalidReceiptException {
    byte[] bytes = decodeBase64url(text);
    if (bytes == null) {
      throw new InvalidReceiptException(Kind.MALFORMED);
    }
    return bytes;
  }

  /** Unpadded base64url, strictly: {@code null} for anything else. Shared with answers. */
  static byte[] decodeBase64url(String text) {
    if (!BASE64URL.matcher(text).matches() || text.length() % 4 == 1) {
      return null;
    }
    return Base64.getUrlDecoder().decode(text);
  }

  /** The first group of {@code pattern}'s first match in {@code text}, or {@code null}. */
  static String group(Pattern pattern, String text) {
    Matcher m = pattern.matcher(text);
    return m.find() ? m.group(1) : null;
  }

  /** Whether {@code signature} is a composite one over {@code message} by {@code publicKey}. */
  static boolean compositeVerify(byte[] publicKey, byte[] message, byte[] signature)
      throws GeneralSecurityException {
    if (publicKey.length != ED25519_PUBLIC + ML_DSA_65_PUBLIC
        || signature.length != ED25519_SIGNATURE + ML_DSA_65_SIGNATURE) {
      return false;
    }
    byte[] labelled = concat(DOMAIN, message);
    boolean ed =
        component(
            "Ed25519",
            ED25519_SPKI,
            Arrays.copyOfRange(publicKey, 0, ED25519_PUBLIC),
            labelled,
            Arrays.copyOfRange(signature, 0, ED25519_SIGNATURE));
    boolean ml =
        component(
            "ML-DSA",
            ML_DSA_65_SPKI,
            Arrays.copyOfRange(publicKey, ED25519_PUBLIC, publicKey.length),
            labelled,
            Arrays.copyOfRange(signature, ED25519_SIGNATURE, signature.length));
    return ed && ml;
  }

  private static boolean component(
      String algorithm, byte[] spki, byte[] key, byte[] message, byte[] signature)
      throws GeneralSecurityException {
    PublicKey publicKey;
    try {
      publicKey =
          KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(concat(spki, key)));
    } catch (java.security.spec.InvalidKeySpecException e) {
      // A key the JDK cannot read is not the key that signed.
      return false;
    }
    Signature verifier = Signature.getInstance(algorithm);
    try {
      verifier.initVerify(publicKey);
    } catch (java.security.InvalidKeyException e) {
      // The JDK decodes an Ed25519 point here, not when it reads the
      // key: one out of range is not the key that signed either.
      return false;
    }
    verifier.update(message);
    try {
      return verifier.verify(signature);
    } catch (java.security.SignatureException e) {
      return false;
    }
  }

  static byte[] concat(byte[] a, byte[] b) {
    byte[] out = Arrays.copyOf(a, a.length + b.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }
}
