// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Plays whole conversations between an agent, the guard, a server and a
//! person (ADR 0024). No call may reach the server without a yes, and no
//! answer with hidden text or orders may reach the agent.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| tunnelward_guard::conversation::play(data));
