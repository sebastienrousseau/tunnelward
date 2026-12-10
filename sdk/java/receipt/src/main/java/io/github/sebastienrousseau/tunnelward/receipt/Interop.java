// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

package io.github.sebastienrousseau.tunnelward.receipt;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;

/**
 * The verifier side of two interop checks, printing per line read {@code ok <payload JSON>} or
 * {@code error <kind>}:
 *
 * <ul>
 *   <li>{@code java Interop.java <receipt key, base64url>} reads one receipt per line
 *       (crates/tw-audit/tests/sdk_receipts.rs);
 *   <li>{@code java Interop.java answer} reads {@code <key> <token> <request> <answer>}, key and
 *       bodies in base64url (crates/tw-mcp/tests/answer_vectors.rs).
 * </ul>
 */
final class Interop {
  private Interop() {}

  public static void main(String[] args) throws Exception {
    boolean answers = "answer".equals(args[0]);
    byte[] receiptKey = answers ? null : Base64.getUrlDecoder().decode(args[0]);
    BufferedReader in =
        new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
    for (String line = in.readLine(); line != null; line = in.readLine()) {
      System.out.println(answers ? answer(line) : receipt(receiptKey, line));
      System.out.flush();
    }
  }

  private static String receipt(byte[] publicKey, String line) throws Exception {
    try {
      return "ok " + TunnelwardReceipt.verify(publicKey, line);
    } catch (TunnelwardReceipt.InvalidReceiptException e) {
      return "error " + e.kind().name().toLowerCase(Locale.ROOT);
    }
  }

  private static String answer(String line) throws Exception {
    String[] parts = line.split(" ", -1);
    Base64.Decoder base64 = Base64.getUrlDecoder();
    try {
      return "ok "
          + TunnelwardAnswer.verify(
              base64.decode(parts[0]), parts[1], base64.decode(parts[2]), base64.decode(parts[3]));
    } catch (TunnelwardAnswer.InvalidAnswerException e) {
      return "error " + e.kind().name().toLowerCase(Locale.ROOT);
    }
  }
}
