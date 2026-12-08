// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

package io.github.sebastienrousseau.tunnelward.receipt;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * The verifier side of the receipt interop check (crates/tw-audit/tests/sdk_receipts.rs), run
 * with {@code java Interop.java <receipt key, base64url>}: reads one receipt per line and prints
 * {@code ok <payload JSON>} or {@code error <kind>}.
 */
final class Interop {
  private Interop() {}

  public static void main(String[] args) throws Exception {
    byte[] publicKey = Base64.getUrlDecoder().decode(args[0]);
    BufferedReader in =
        new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
    for (String line = in.readLine(); line != null; line = in.readLine()) {
      try {
        System.out.println("ok " + TunnelwardReceipt.verify(publicKey, line));
      } catch (TunnelwardReceipt.InvalidReceiptException e) {
        System.out.println("error " + e.kind().name().toLowerCase(java.util.Locale.ROOT));
      }
      System.out.flush();
    }
  }
}
