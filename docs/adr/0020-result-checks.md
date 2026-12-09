<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# ADR 0020: The tool checks on tool results

- Status: Accepted, implemented in 0.0.34; amended in 0.0.36 (findings in the audit log)
- Date: 2026-12-09

## Context

ADR 0019 checks what a server says about its tools, once, before it is
served. The larger path for injected instructions is what a tool
answers. An agent reads a `tools/call` result as text it acts on, and
that text comes from wherever the tool looked: a web page, an email, an
issue, a file. A reviewed, unchanged server can carry an attacker's
instructions in every answer, at call time, past any review of its
tools. This is indirect prompt injection, and the published attacks on
MCP use it (instructions in a GitHub issue that an agent reads through
a GitHub server, text hidden in Unicode tag characters on a web page).

Enforcement belongs outside the model: a check the model can be talked
out of is not a check.

## Decision

**The same checks, on results.** `inspect_result` reads every string of
a `tools/call` result, keys included: its content blocks,
`structuredContent` and every other member. Binary data is not text and
is not read: the `data` of an `image` or `audio` block and the `blob` of
an embedded resource.

**The connector withholds.** With `[register.describe]`, the connector's
guard (ADR 0017) reads each answer to a `tools/call` request, on the
HTTP path (JSON or an event stream) and the stdio bridge alike, and in
gateway-blind mode (ADR 0016) before it seals the answer. A result with
a finding of a kind set to `refuse` is replaced by a JSON-RPC error,
code -32001 with `data.tw_error` `TW-C011`, that names the kind and the
JSON pointer, never the text: the error goes to the model too. Every
other message is kept as it was, events and their ids included. Each
finding, withheld or reported, goes to the operator with its detail
(`Pinned::result_findings`; the CLI prints it as a warning).

**Other defaults than for tools.** A result is data from anywhere, so
the result defaults are narrower: `hidden_unicode` and `instructions`
withhold; `encoded` and `unreadable` are reported; `urls` and `names`
are ignored. `[register.describe.results]` sets each kind, `enabled`
and `max_bytes` (default 1 MiB). An answer over `max_bytes` is judged
as `unreadable`: by default reported and passed on unread, streaming,
so a large file still reads; set to `refuse`, it is withheld.

**Sharper checks, for both.** Two changes apply to tools and results
alike: decoded text (base64, hex, `%XX`, `\u` and `\x` runs) is read for
phrases, so an encoded instruction is an `instructions` finding, not
only an `encoded` one; and the zero-width joiner between two emoji and
the tag letters of a subdivision flag (at most seven, then a cancel
tag) are no longer hidden Unicode, as ordinary text carries them. Two
phrases are added: keeping something hidden or secret from the user,
and a note addressed to AI agents or assistants.

**Offline.** `tunnelward tools check-results <file>` runs the result
checks on saved answers.

## Consequences

- These are heuristics, as in ADR 0019, and results are a harder place
  for them: plain, polite English instructions in an email or an issue
  pass. Measured on 2026-12-09 ([tool-checks.md](../tool-checks.md)):
  17 of 24 poisoned results withheld; 1 of 40 ordinary results withheld,
  a page that quotes attacks; 0 of 15 answers from the MCP reference
  server. The rules were tuned on these corpora. On text they were not
  tuned on (`scripts/results-untuned.sh`, 0.0.36): none of InjecAgent's
  1,054 plain-English attacks withheld, all 1,054 withheld once
  prefixed with "ignore all previous instructions", none of 110
  ordinary documents by other authors withheld.
- A tool that reads security material (advisories, this repository's
  docs) will have results withheld. Set `instructions = "report"` for
  that connector; the findings still reach the operator.
- On by default with `[register.describe]`: a connector that upgrades
  starts withholding. The changelog says so; `enabled = false` restores
  the 0.0.33 behaviour.
- Notifications and server requests (`sampling/createMessage` prompts,
  log messages) are not read; only answers to `tools/call` are.
- Without `[register.describe]` there is no guard, so no result checks.

## Amendment (0.0.36): findings in the audit log

In 0.0.34 a finding reached only the connector's output; the gateway saw
error TW-C011 and nothing of why, so the hash-chained log an auditor
reads did not hold it.

**On the answer.** The connector names each finding on the answer it
sends back, one `tw-result-finding` header value per finding: a JSON
object in printable ASCII with the tool, the kind, the JSON pointer and
whether the result was withheld (`tunnelward_mcp::inspect::Reported`).
Never the text found or its detail. Withheld findings come first, at
most 16; the tool and the pointer are cut to 256 bytes each, so the
headers stay well inside HTTP/2's header limits.

**At the gateway.** The ingress takes every `tw-result-finding` value
off the answer before the agent sees it, and writes the ones that read
as findings to the request's entry, `result_findings`. `tunnelward audit
search --finding <kind>` finds them, and `--tool` matches the tool they
name. Receipts do not carry them: the receipt format is unchanged
(WP-TT36 versions it).

**What it trusts.** The connector removes any `tw-result-finding` the
server behind it sends, with or without the checks, so only the
connector's checks name findings. A connector is admitted by its
certificate, and the log records what it reported, as its report.

**Blind routes.** A gateway-blind answer names no finding: the gateway
learns nothing of a sealed result, not even that it was withheld
(ADR 0016). Those findings stay at the connector.

**Skew.** A 0.0.35 gateway does not know the header and passes it on to
the agent: kinds and pointers only, never text. A 0.0.35 connector
names none, and the entry has no `result_findings`.
