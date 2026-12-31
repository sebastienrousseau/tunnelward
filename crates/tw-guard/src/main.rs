// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! `tunnelward-guard` stands between an AI agent and one MCP tool server
//! on this computer (ADR 0024).
//!
//! The agent starts the guard in place of the server. The guard starts the
//! server locked in, shows the agent only the tools that the person has
//! seen, asks before a call, and signs a log of what it decided. An agent
//! that can run commands by itself can go around it.

mod ask;
mod command;
mod history;
mod lock;
mod look;
mod pipe;
mod places;
mod profile;
mod relay;
mod run;
#[cfg(test)]
mod shared_tests;
mod words;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match command::main(&args) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("tunnelward-guard: {why}");
            ExitCode::FAILURE
        }
    }
}
