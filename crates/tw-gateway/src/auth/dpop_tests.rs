// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn urls_compare_after_normalising() {
    assert_eq!(
        normal("HTTPS://MCP.Example.org:443/mcp?x=1#f").as_deref(),
        Some("https://mcp.example.org/mcp")
    );
    assert_eq!(normal("https://h").as_deref(), Some("https://h/"));
    assert_eq!(
        normal("https://h:8443/a").as_deref(),
        Some("https://h:8443/a")
    );
    assert_eq!(normal("/relative"), None);
}
