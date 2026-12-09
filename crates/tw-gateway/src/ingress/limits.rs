// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The ingress's limits: what costs nothing to check before the body is
//! read (URL length, declared size, the address's rate), and, once the
//! token is checked, the OAuth client's rate (G13).

use std::time::Instant;

use http::header::CONTENT_LENGTH;
use http::{Request, StatusCode};
use hyper::body::Incoming;

use super::Ingress;
use crate::RequestInfo;
use crate::refusal::Refusal;

impl Ingress {
    /// Counts the request against its OAuth client's budget (G13): the
    /// token's `client_id`, else its `sub`. A request with no token, or a
    /// gateway with no per-client limit, is not counted.
    pub(super) async fn limit_client(&self, info: &RequestInfo) -> Result<(), Refusal> {
        let inner = &self.gateway.inner;
        let (Some(limit), Some(client)) = (
            &inner.clients,
            info.client_id.as_ref().or(info.subject.as_ref()),
        ) else {
            return Ok(());
        };
        let state = inner.config.state.as_ref();
        limit
            .check(state, client.clone(), Instant::now())
            .await
            .map_err(|wait| Refusal {
                retry_after: Some(wait),
                ..Refusal::new(
                    "TW-I014",
                    StatusCode::TOO_MANY_REQUESTS,
                    "the client is over its rate limit",
                )
            })
    }

    /// Checks that cost nothing: URL length, declared body size, rate.
    pub(super) async fn admit(
        &self,
        request: &Request<Incoming>,
        info: &RequestInfo,
    ) -> Result<(), Refusal> {
        let ingress = &self.gateway.inner.config.ingress;
        if request.uri().to_string().len() > ingress.max_url_len {
            return Err(Refusal::new(
                "TW-I001",
                StatusCode::URI_TOO_LONG,
                "URL over the limit",
            ));
        }
        let declared = request
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        if declared.is_some_and(|n| n > ingress.max_body as u64) {
            return Err(Refusal::new(
                "TW-I002",
                StatusCode::PAYLOAD_TOO_LARGE,
                "declared body over the limit",
            ));
        }
        let inner = &self.gateway.inner;
        inner
            .limiter
            .check(
                inner.config.state.as_ref(),
                info.client.client,
                Instant::now(),
            )
            .await
            .map_err(|wait| Refusal {
                retry_after: Some(wait),
                ..Refusal::new("TW-I004", StatusCode::TOO_MANY_REQUESTS, "rate limit")
            })
    }
}
