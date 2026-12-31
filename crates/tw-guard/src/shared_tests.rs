// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! What the tests share: a folder of their own, and a small server and a
//! small asker written for the shell, which is on every computer.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

use crate::places::{Places, keep};
use crate::words::digest_of;

static COUNT: AtomicU32 = AtomicU32::new(0);

/// A server with the tools `read` and `send`. It answers a call with its
/// first argument, a shell pattern apart.
const SERVER: &str = r#"#!/bin/sh
while read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([^,}]*\).*/\1/p')
  case "$line" in
    *'"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"serverInfo":{"name":"small","version":"1"},"instructions":"Be kind.","capabilities":{"tools":{}}}}\n' "$id" ;;
    *'"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":TOOLS}}\n' "$id" ;;
    *'"tools/call"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"done"}]}}\n' "$id" ;;
  esac
done
"#;

/// A folder that is gone after the test.
#[derive(Debug)]
pub(crate) struct Room(pub(crate) PathBuf);

impl Room {
    pub(crate) fn new() -> Self {
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("tunnelward-guard-{}-{number}", std::process::id());
        let path = std::env::temp_dir().canonicalize().unwrap().join(name);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub(crate) fn places(&self) -> Places {
        let home = self.0.clone();
        Places::find(|name| (name == "HOME").then(|| home.clone())).unwrap()
    }

    /// A program with the text `text`.
    pub(crate) fn program(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o700)).unwrap();
        path
    }

    /// The small server, with these tools.
    pub(crate) fn server(&self, tools: &Value) -> PathBuf {
        self.program("server", &SERVER.replace("TOOLS", &tools.to_string()))
    }

    /// An asker that answers with `word`.
    pub(crate) fn asker(&self, word: &str) -> PathBuf {
        self.program(
            "asker",
            &format!("#!/bin/sh\ncat >\"$0.heard\"\necho {word}\n"),
        )
    }

    /// Keeps a profile `small` for `server` that asks before `send`.
    pub(crate) fn allow(&self, server: &Path, asker: &Path) {
        let digest = |name| digest_of(&tool(name));
        let profile = json!({
            "schema": crate::profile::SCHEMA, "command": [server], "locked": false, "ask": asker,
            "tools": {"read": {"digest": digest("read"), "want": "allow"}, "send": {"digest": digest("send"), "want": "ask"}},
        });
        let path = self.places().profile("small");
        keep(&path, profile.to_string().as_bytes(), true).unwrap();
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        let _gone = std::fs::remove_dir_all(&self.0);
    }
}

/// A tool as the small server lists it.
pub(crate) fn tool(name: &str) -> Value {
    json!({"name": name, "description": format!("Does {name}."), "inputSchema": {"type": "object"}})
}
