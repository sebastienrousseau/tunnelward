// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Answers the connector signs (ADR 0023). With an [`AnswerSigner`], a
//! POST carrying a `tools/call` is hashed as it came from the gateway,
//! goes through the guard and gateway-blind mode as before, and its
//! answer is read whole, up to the signer's limit, and sent on with a
//! `tw-answer` token over both bodies. The body signed is the one sent:
//! after any withheld result is replaced, and sealed in blind mode.
//!
//! Anything else, and an answer over the limit, goes on unsigned: an
//! agent that expects a token refuses an answer without one, and a
//! token never covers part of a body.

use bytes::Bytes;
use http::{HeaderValue, Method, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use serde_json::Value;
use tunnelward_crypto::composite::SigningKey;
use tunnelward_mcp::answer::{self, Answer};

use crate::blind::{full, rebuilt};
use crate::forward::{ForwardBody, Outgoing, error_response};
use crate::guard::{Prefixed, Read, read};
use crate::stdio::StdioBody;

/// The header naming the gateway's id for the request.
const REQUEST_ID: &str = "tw-request-id";

/// Signs the answers to `tools/call` with the connector's own composite
/// key (ADR 0023).
pub struct AnswerSigner {
    key: SigningKey,
    max_bytes: usize,
}

impl core::fmt::Debug for AnswerSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AnswerSigner")
            .field("key", &answer::key_id(&self.key.public_key()))
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

impl AnswerSigner {
    /// Signs with `key` answers of at most [`crate::DEFAULT_MAX_RESULT`]
    /// bytes.
    #[must_use]
    pub const fn new(key: SigningKey) -> Self {
        Self {
            key,
            max_bytes: crate::DEFAULT_MAX_RESULT,
        }
    }

    /// Signs answers of at most `max_bytes`; longer ones go unsigned.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// The most bytes of an answer signed.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// The id of the key that signs, as tokens name it.
    #[must_use]
    pub fn key_id(&self) -> String {
        answer::key_id(&self.key.public_key())
    }

    /// `request` as it came, and what the token will say of it when its
    /// answer is to be signed; or the refusal of a body over the limit.
    pub(crate) async fn before(
        &self,
        request: Outgoing,
    ) -> Result<(Outgoing, Option<Pending>), Response<ForwardBody>> {
        if request.method() != Method::POST {
            return Ok((request, None));
        }
        let (parts, body) = request.into_parts();
        let Ok(body) = Limited::new(body, tunnelward_mcp::MAX_BODY)
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
        else {
            return Err(error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request is over the answer signer's limit",
            ));
        };
        let messages = crate::tools::answers(false, &body);
        let pending = (!crate::results::calls(&messages).is_empty()).then(|| Pending {
            request_id: request_id(&parts.headers),
            request: body.clone(),
        });
        Ok((rebuilt(parts, body), pending))
    }

    /// `response` with its token, when it is read whole within the
    /// limit; as it came otherwise.
    pub(crate) async fn after(
        &self,
        pending: Pending,
        response: Response<ForwardBody>,
    ) -> Response<ForwardBody> {
        let (mut parts, body) = response.into_parts();
        let body = match read(body, self.max_bytes).await {
            Read::Whole(body) => body,
            Read::Over(prefix, rest) => {
                return Response::from_parts(parts, Prefixed::new(prefix, rest).boxed());
            }
            Read::Failed => {
                return error_response(StatusCode::BAD_GATEWAY, "the server's answer failed");
            }
        };
        self.stamp(pending, &body, &mut parts);
        Response::from_parts(parts, full(body))
    }

    /// An answer the stdio bridge holds whole, to `request` with
    /// `messages`: with its token when one of them is a `tools/call`
    /// and it is within the limit.
    pub(crate) async fn whole(
        &self,
        request_id: Option<String>,
        request: Bytes,
        messages: &[Value],
        response: Response<StdioBody>,
    ) -> Response<StdioBody> {
        if crate::results::calls(messages).is_empty() {
            return response;
        }
        let (mut parts, body) = response.into_parts();
        let Ok(body) = body
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes);
        if body.len() <= self.max_bytes {
            let pending = Pending {
                request_id,
                request,
            };
            self.stamp(pending, &body, &mut parts);
        }
        Response::from_parts(parts, Full::new(body).boxed())
    }

    /// Puts the token over `pending`'s request and `body` on `parts`.
    fn stamp(&self, pending: Pending, body: &[u8], parts: &mut http::response::Parts) {
        let said = Answer::new(
            pending.request_id,
            &pending.request,
            body,
            parts.status.as_u16(),
        );
        if let Some(value) = answer::sign(&self.key, &said)
            .ok()
            .and_then(|t| HeaderValue::from_str(&t).ok())
        {
            parts.headers.insert(answer::HEADER, value);
        }
    }
}

/// The gateway's id for the request `headers` came with.
pub(crate) fn request_id(headers: &http::HeaderMap) -> Option<String> {
    (headers.get(REQUEST_ID))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// What the token will say of a request whose answer is to be signed.
pub(crate) struct Pending {
    request_id: Option<String>,
    request: Bytes,
}
