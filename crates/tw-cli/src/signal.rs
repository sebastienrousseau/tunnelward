// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Stopping on a signal: SIGTERM (Kubernetes, systemd) or SIGINT (Ctrl-C)
//! on Unix, Ctrl-C on Windows. The gateway and the connector then stop
//! taking new work and let what is in flight finish (FR-7, G7).

/// The stop signals, watched from the moment [`Stop::watch`] returns.
///
/// Make one before announcing readiness: a signal that arrives before its
/// handler is installed takes the default action and kills the process
/// without draining, so a pod stopped just after it starts would not
/// drain.
pub(crate) struct Stop {
    #[cfg(unix)]
    signals: Option<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>,
    #[cfg(not(unix))]
    ctrl_c: Option<tokio::signal::windows::CtrlC>,
}

impl Stop {
    /// Installs the handlers now. Must run inside a Tokio runtime.
    pub(crate) fn watch() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let term = signal(SignalKind::terminate());
            let int = signal(SignalKind::interrupt());
            Self {
                signals: term.ok().zip(int.ok()),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                ctrl_c: tokio::signal::windows::ctrl_c().ok(),
            }
        }
    }

    /// Resolves when the process is asked to stop. If the signals could not
    /// be watched it never resolves, and the process stops as it did before.
    pub(crate) async fn asked(self) {
        #[cfg(unix)]
        {
            let Some((mut term, mut int)) = self.signals else {
                return std::future::pending().await;
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            match self.ctrl_c {
                Some(mut ctrl_c) => {
                    let _asked = ctrl_c.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        }
    }
}
