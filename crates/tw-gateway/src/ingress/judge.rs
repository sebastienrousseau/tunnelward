// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Judging a buffered request: whether its MCP headers mirror its body
//! (TW-I015), what its body says (a claim the
//! evidence does not back, its digest for the audit log, its MCP
//! envelope for observers), its risk score (FR-16), then the tool
//! policy (FR-4), then, for a high-impact call, its approval (FR-17).

use bytes::Bytes;
use http::Request;
use http_body_util::Full;

use super::Ingress;
use crate::RequestInfo;
use crate::refusal::Refusal;

impl Ingress {
    /// Scores the request (FR-16) and has the policy decide it: whether
    /// a call is to a high-impact tool.
    pub(super) async fn judge(
        &self,
        request: &Request<Full<Bytes>>,
        body: &Bytes,
        info: &mut RequestInfo,
    ) -> Result<bool, Refusal> {
        // First: everything after reads the body, and what it judges must
        // be what a router acting on the headers runs (TW-I015).
        crate::mirrored::check(request, body)?;
        crate::mismatch::from_body(info, body);
        if self.gateway.inner.config.audit.is_some() {
            crate::audit::body(info, body);
        }
        self.envelope(request, body, info);
        self.assess(request, body, info).await?;
        let high_impact = self.decide(request, body, info)?;
        let config = &self.gateway.inner.config;
        if high_impact && let Some(approvals) = &config.ingress.approvals {
            crate::approval::gate(approvals, config.state.as_ref(), body, info).await?;
        }
        Ok(high_impact)
    }

    /// The policy's decision on every call in the request, if there is a
    /// policy: whether one is to a high-impact tool.
    /// In shadow mode, notes in the audit trail what it would have
    /// denied.
    fn decide(
        &self,
        request: &Request<Full<Bytes>>,
        body: &Bytes,
        info: &mut RequestInfo,
    ) -> Result<bool, Refusal> {
        let Some(engine) = self.gateway.policy() else {
            return Ok(false);
        };
        let verdict = crate::policy::decide(engine.as_ref(), request.method(), body, info)?;
        info.trail.would_deny = verdict.would_deny;
        Ok(verdict.high_impact)
    }
}
