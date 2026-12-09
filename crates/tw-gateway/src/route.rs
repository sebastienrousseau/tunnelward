// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! Matching a request to a route claim.

use bytes::Bytes;
use http::uri::{Authority, Scheme, Uri};
use http_body_util::Full;
use hyper::Request;
use tunnelward_proto::CATCH_ALL_ROUTE;

use crate::{SendError, Target};

impl Target {
    /// The target of a request whose URI is absolute.
    pub(crate) fn of(request: &Request<Full<Bytes>>) -> Self {
        let host = request.uri().host().map(str::to_ascii_lowercase);
        Self {
            host,
            path: request.uri().path().to_owned(),
        }
    }
}

/// Gives `request` a scheme (`http`) and an authority (its `Host` header,
/// else `localhost`) when it lacks them: HTTP/2 requires both.
pub(crate) fn absolute(
    mut request: Request<Full<Bytes>>,
) -> Result<Request<Full<Bytes>>, SendError> {
    if request.uri().scheme().is_some() && request.uri().authority().is_some() {
        return Ok(request);
    }
    let host = request
        .headers()
        .get(http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("localhost");
    let authority = Authority::try_from(host).map_err(|e| SendError::BadRequest(e.into()))?;
    let mut parts = request.uri().clone().into_parts();
    parts.scheme = Some(Scheme::HTTP);
    parts.authority = Some(authority);
    *request.uri_mut() = Uri::from_parts(parts).map_err(|e| SendError::BadRequest(e.into()))?;
    Ok(request)
}

/// Whether a connector claiming `domains` serves `host`. No domains means
/// any host; `*.example.org` matches any name ending in `.example.org`.
pub(crate) fn domain_matches(domains: &[String], host: Option<&str>) -> bool {
    if domains.is_empty() {
        return true;
    }
    let Some(host) = host else { return false };
    domains.iter().any(|d| match d.strip_prefix('*') {
        Some(suffix) => host.len() > suffix.len() && host.ends_with(suffix),
        None => d == host,
    })
}

/// How well `route` claims `path`: `None` when it does not, otherwise a
/// score where a longer route wins and the catch-all scores lowest.
/// `mcp/echo` claims `/mcp/echo` and `/mcp/echo/...`, never `/mcp/echoes`.
pub(crate) fn route_score(route: &str, path: &str) -> Option<usize> {
    if route == CATCH_ALL_ROUTE {
        return Some(0);
    }
    let rest = path.strip_prefix('/')?.strip_prefix(route)?;
    (rest.is_empty() || rest.starts_with('/')).then_some(route.len() + 1)
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod tests;
