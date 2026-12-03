// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Feeds arbitrary bytes to the certificate readers renewal uses on the
//! SVID a connector presents (its key and validity). They must never
//! panic, and a key they return is an uncompressed P-256 point.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tunnelward_identity::enrol::{public_key, validity};

fuzz_target!(|data: &[u8]| {
    if let Some(key) = public_key(data) {
        assert_eq!(key.len(), 65, "returned a {}-byte key", key.len());
        assert_eq!(key[0], 4, "returned a compressed or invalid point");
    }
    let _ = validity(data);
});
