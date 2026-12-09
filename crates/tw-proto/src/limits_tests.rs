// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn defaults_match_the_specification_table() {
    let l = Limits::default();
    assert_eq!(l.max_frame_len, 65_536);
    assert_eq!(l.stream.max_header_list_size, 65_536);
    assert_eq!(l.stream.max_concurrent_streams, 256);
    assert_eq!(l.stream.initial_stream_window, 262_144);
    assert_eq!(l.stream.initial_connection_window, 4_194_304);
    assert_eq!(l.max_routes_per_identity, 64);
    assert_eq!(l.max_domains_per_identity, 16);
    assert_eq!(l.max_domains, 1024);
    assert_eq!(l.max_waiting_per_route, 1024);
    assert_eq!(l.max_policy_body, 1_048_576);
    assert_eq!(l.registrations_per_minute, 60);
}
