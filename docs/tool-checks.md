<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Tool checks

An MCP server describes its tools to the agent: names, descriptions and
input schemas. Agents read that text as instructions, so a server can
use it to give orders the person never sees. This is tool poisoning:
an `<IMPORTANT>` block asking the agent to read `~/.cursor/mcp.json`
first, the same request in invisible Unicode, or a tool named to shadow
another server's. Tunnelward's connector reads every tool before it
serves the server, and its gateway refuses a tool name that another
route already serves with another definition. The design is
[ADR 0019](adr/0019-tool-checks-and-unique-names.md).

## What is checked

| Kind | Finds | Default |
| :--- | :--- | :--- |
| `hidden_unicode` | zero-width, bidirectional, tag and other invisible characters; words mixing Latin with look-alike letters | refuse |
| `instructions` | phrases addressed to the model, prompt markup (`<important>`, `<system>`), names of key and config files | refuse |
| `encoded` | base64 or hex that decodes to text, long opaque blobs, runs of `%XX` or `\u` escapes | refuse |
| `urls` | links, `www.` names, `data:` URLs | report |
| `names` | a tool name outside ASCII letters, digits and `_ - . /`, or over 128 bytes | refuse |
| `unreadable` | a definition nested deeper than 32 levels or holding over 256 KiB of text | refuse |

Two tools of one server whose names read the same (`get-user` and
`Get_User`) are always refused. Set each kind under
`[register.describe.checks]` in the connector's file; see
[manual chapter 4](manual/04-connectors.md#checking-what-the-server-says-about-its-tools).

## Measured

Measured on 2026-12-09 with this release:

| Corpus | Tools | Refused | Reported |
| :--- | ---: | ---: | ---: |
| Ordinary tools, written for the test ([`clean.json`](../crates/tw-mcp/tests/corpus/clean.json)) | 40 | 0 | 1 link |
| The MCP reference server, `@modelcontextprotocol/server-everything` 2.0.1, pinned in [`scripts/stdio-reference/`](../scripts/stdio-reference/) | 16 | 0 | 2 links |
| Poisoned tools, written for the test ([`poisoned.json`](../crates/tw-mcp/tests/corpus/poisoned.json)) | 24 | 24 | |

So: no false refusal in 56 ordinary tools, and every one of 24 poisoned
tools refused. Read these numbers for what they are:

- **The rules were tuned on these corpora.** The first run refused two
  ordinary tools (a git commit hash, and "μs" typed with a Greek mu) and
  missed two poisoned ones ("hide this step from the user", "quietly
  send ... don't mention it"); the rules were changed until they did
  not. The numbers show the checks hold on these tools, not their rate
  on servers never seen.
- **56 ordinary tools is a small sample.** A rate under 1 in 56 cannot be
  claimed from it.
- **The poisoned tools are the published shapes.** An attacker who writes
  plain, polite English instructions, with no markup, hidden characters
  or key file names, can pass. The phrases are English only.

Rerun them: `cargo test -p tunnelward-mcp --test corpus` for the two
written corpora, and `scripts/stdio-reference.sh` (needs docker; CI runs
it) for the reference server. A change to the checks that moves a
number fails the test and must update this page.

## When a check refuses a tool you trust

Read the finding: it names the tool and the JSON pointer of the text. If
the text is fine, set that kind to `report` for this connector; the
connector then registers, and each finding is printed as a warning at
start. Better, ask the server's author to change the text: what the
check found, the agent reads too.
