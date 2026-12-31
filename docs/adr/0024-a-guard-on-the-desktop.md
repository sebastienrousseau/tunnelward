<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# ADR 0024: A guard between an agent and an MCP server on one computer

- Status: Accepted, not released yet
- Date: 2026-12-31

## Context

The gateway and the connector protect servers in a network. On a desktop
an agent starts an MCP server as a child process, over stdio. That server
has all rights of the person: it reads their keys, uses the network and
can change its tools from one day to the next. The checks of ADR 0017,
0019 and 0020 and the signed log exist, but only behind a gateway.

Beonux, a Linux desktop, needs these checks for its first release. The
owner decided on 2026-12-31 that it takes the guard and not the tunnel.

## Decision

- **A program of its own, `tunnelward-guard`.** The agent starts it in
  place of the server. It has no network code and no async runtime, and
  uses only crates that are in the workspace already.
- **A profile for each server.** It names the program, the folders, the
  network, the variables and each tool with the digest of its definition.
  A person sees it before it is kept. The guard reads it again before
  each call, each answer of the person and each message of the server. A
  yes for the session ends when the entry of its tool changes.
- **Only tools pass.** Every method but the handshake, `ping`,
  `tools/list` and `tools/call` is refused. The server cannot use the
  agent's model or question the person. Messages are written anew, so
  that the agent, the guard and the server read the same thing. What an
  agent adds beside the arguments, where the person does not see it, is
  left out. Ids and tokens have at most 64 bytes.
- **Every text of an answer is read to its end**, names, pictures and
  encoded text too. The letters of the whole answer are read as one text,
  so that an order is found however it is cut or spelled. There is no size
  or depth after which something passes unread.
- **An answer is held to less than a tool's definition.** It is a file or a
  page of somebody else. "You are now logged in", a link or `~/.ssh` is
  ordinary there and strange in a definition. An answer is kept back for a
  few clear orders to the model, for the markup of prompts, and for texts
  in signs that nobody can see.
- **A changed tool is gone.** It is not shown and not called, also when
  it changes back in the same session.
- **The person decides.** Another program shows the question, by default
  `/usr/lib/tunnelward/ask`, which belongs to the system. Without an
  answer there is no yes. After two refusals, or four questions without
  an answer, the person is not asked again for this tool in this session.
- **The server is locked in** with bubblewrap: namespaces of its own, no
  network unless allowed, an empty home that is kept for it, and the named
  folders. No folder may hold the whole home, the guard's own files or the
  sockets of the system. Where bubblewrap is missing, the server does not
  start unless the profile says `"locked": false`.
- **No start opens more than the person saw.** A server that may write to a
  folder can leave a link there, also in place of its own program. So the
  first look keeps the real path of all that is open, and a start that
  would open another folder is refused. The files of the program are
  closed to changes, also in a folder that the server may write to.
- **A guard that cannot write its log stops.**
- **Each decision is signed.** One log for each session, a checkpoint
  after each line, with the digest of the arguments and never the values.

## Consequences

- An agent that can run commands by itself can go around the guard, by
  starting the server directly. The guard protects from tools, not from
  the agent.
- A program that runs as the same person can change a profile, read the
  key and write a log that verifies. The log shows a change by somebody
  without the key.
- Whoever starts the guard gives it its surroundings, the socket of the
  desktop among them. An agent that can run commands can start one with a
  false desktop that says yes.
- A whole log file that is deleted is not noticed.
- The check of answers is a help, not a wall. It knows a few clear orders
  in English and French and the hidden signs of Unicode. Other wordings
  and languages, and words inside a picture, pass. Of 24 poisoned answers
  written for the tests it keeps back 9 (`docs/tool-checks.md`). What
  protects the person is the question and the locked server.
- The log is written by a thread of its own. The call that meets a full
  disk may pass before the guard stops.
- Between working out the folders and opening them there is a moment. A
  second session of the same server that may write to one of them could
  put a link there just then. Handing open folders to bubblewrap
  (`--bind-fd`) would close it.
- A server that may write to the folder of its own environment, because
  the person named exactly that folder, can change its program for the
  next start. It stays locked in, and the digests of its tools are what
  shows it.
- The network is open or closed. An open one reaches programs on this
  computer too.
- The profile, the question and the answers in JSON are promises to
  programs that use them. They carry a version in their schema.

## Alternatives

- **A command of the `tunnelward` binary.** It holds the gateway and its
  network code, about 9 MB. A guard should be small enough to read.
- **To ask in the agent's window (elicitation).** The agent could answer
  for the person.
