// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn published_agent_names_name_their_provider() {
    for ua in [
        "Claude-User/1.0",
        "ClaudeBot",
        "Mozilla/5.0 (compatible; Claude-SearchBot)",
    ] {
        assert_eq!(claimed_provider(ua), Some("anthropic"), "{ua}");
    }
    for ua in [
        "ChatGPT-User/1.0",
        "GPTBot/1.1",
        "OAI-SearchBot/1.0",
        "openai-mcp",
    ] {
        assert_eq!(claimed_provider(ua), Some("openai"), "{ua}");
    }
    assert_eq!(claimed_provider("curl/8.7.1"), None);
    assert_eq!(claimed_provider("Mozilla/5.0 Safari"), None);
}
