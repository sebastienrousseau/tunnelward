// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Feeds arbitrary bytes to the enrolment CA's signing-request reader,
//! which the gateway runs on what any client POSTs before it is
//! authenticated. It must never panic, and a key it accepts is an
//! uncompressed P-256 point.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tunnelward_identity::enrol::requested_key;

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = requested_key(data) {
        assert_eq!(key.len(), 65, "accepted a {}-byte key", key.len());
        assert_eq!(key[0], 4, "accepted a compressed or invalid point");
    }
});
