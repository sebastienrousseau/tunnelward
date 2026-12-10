// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The tool-list guard on the HTTP path (ADR 0017): with a pinned
//! server, POST bodies are buffered within [`tunnelward_mcp::MAX_BODY`]
//! so the guard can see which requests are `initialize` or `tools/list`,
//! and the answers to those are read in full and checked before they go
//! back. With the result checks on (ADR 0020), answers to `tools/call`
//! are read too, up to their own limit, and the withheld ones replaced.
//! Every other answer streams as before.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Frame};
use serde_json::Value;

use crate::blind::{full, rebuilt};
use crate::forward::{Forward, ForwardBody, Outgoing, error_response};
use crate::results::{self, Call, Verdicts};
use crate::tools::{self, Asked, Pinned};

/// Sends `request` through `forward`, checking guarded answers.
pub(crate) async fn send(
    forward: &Forward,
    pinned: &Pinned,
    request: Outgoing,
) -> Response<ForwardBody> {
    let (parts, body) = request.into_parts();
    let Ok(body) = collect(body).await else {
        return error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the request is over the guard's limit",
        );
    };
    let messages = tools::answers(false, &body);
    let asked = tools::asked(&messages);
    let calls = pinned.screen().map(|_| results::calls(&messages));
    let calls = calls.unwrap_or_default();
    let batch = body.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[');
    let answer = forward.send_unguarded(rebuilt(parts, body)).await;
    if asked.is_empty() && calls.is_empty() {
        return answer;
    }
    checked(
        pinned,
        &Guarded {
            asked,
            calls,
            batch,
        },
        answer,
    )
    .await
}

/// The requests in one body whose answers the guard reads.
struct Guarded {
    asked: Vec<(Value, Asked)>,
    calls: Vec<Call>,
    batch: bool,
}

async fn collect(body: ForwardBody) -> Result<Bytes, ()> {
    Limited::new(body, tunnelward_mcp::MAX_BODY)
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .map_err(|_| ())
}

/// `answer`, read in full; replaced with the guard's errors when it
/// shows a changed server, and with the withheld results replaced.
async fn checked(
    pinned: &Pinned,
    guarded: &Guarded,
    answer: Response<ForwardBody>,
) -> Response<ForwardBody> {
    let event_stream = (answer.headers().get(CONTENT_TYPE))
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.starts_with(tunnelward_mcp::EVENT_STREAM));
    let (parts, body) = answer.into_parts();
    let (parts, body) = match whole(pinned, guarded, parts, body).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let answers = tools::answers(event_stream, &body);
    if let Err(stop) = pinned.check(&guarded.asked, &answers) {
        return json(&tools::refusal(&guarded.asked, &stop, guarded.batch));
    }
    let verdicts =
        (pinned.screen()).map_or_else(Verdicts::default, |s| s.verdicts(&guarded.calls, &answers));
    let mut parts = parts;
    results::report(&mut parts.headers, &verdicts.reported);
    if verdicts.errors.is_empty() {
        return Response::from_parts(parts, full(body));
    }
    parts.headers.remove(CONTENT_LENGTH);
    let body = results::rewrite(event_stream, &body, &verdicts.errors);
    Response::from_parts(parts, full(body))
}

/// The answer's body read whole, within the guard's limit; or the
/// response to send instead.
async fn whole(
    pinned: &Pinned,
    guarded: &Guarded,
    parts: http::response::Parts,
    body: ForwardBody,
) -> Result<(http::response::Parts, Bytes), Response<ForwardBody>> {
    let limit = match pinned.screen() {
        Some(screen) if guarded.asked.is_empty() => screen.max_bytes(),
        _ => tunnelward_mcp::MAX_BODY,
    };
    match read(body, limit).await {
        Read::Whole(body) => Ok((parts, body)),
        Read::Over(prefix, rest) if guarded.asked.is_empty() => {
            Err(too_large(pinned, guarded, parts, prefix, rest))
        }
        Read::Over(..) | Read::Failed => Err(error_response(
            StatusCode::BAD_GATEWAY,
            "the server's answer is over the guard's limit",
        )),
    }
}

/// An answer to `tools/call` over the result checks' limit: withheld
/// as [`Kind::Unreadable`](tunnelward_mcp::inspect::Kind) says, or
/// passed on unread.
fn too_large(
    pinned: &Pinned,
    guarded: &Guarded,
    parts: http::response::Parts,
    prefix: Bytes,
    rest: ForwardBody,
) -> Response<ForwardBody> {
    let verdicts =
        (pinned.screen()).map_or_else(Verdicts::default, |s| s.too_large(&guarded.calls));
    let mut errors: Vec<Value> = verdicts.errors.into_iter().map(|(_, e)| e).collect();
    let mut response = match errors.len() {
        0 => Response::from_parts(parts, Prefixed::new(prefix, rest).boxed()),
        1 if !guarded.batch => json(&errors.remove(0)),
        _ => json(&Value::Array(errors)),
    };
    results::report(response.headers_mut(), &verdicts.reported);
    response
}

/// A body read up to a limit.
pub(crate) enum Read {
    Whole(Bytes),
    /// Over the limit: what was read, and the rest unread.
    Over(Bytes, ForwardBody),
    Failed,
}

pub(crate) async fn read(mut body: ForwardBody, limit: usize) -> Read {
    let mut read = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            return Read::Failed;
        };
        if let Ok(data) = frame.into_data() {
            read.extend_from_slice(&data);
            if read.len() > limit {
                return Read::Over(read.freeze(), body);
            }
        }
    }
    Read::Whole(read.freeze())
}

/// Bytes already read, then the rest of a body.
pub(crate) struct Prefixed {
    prefix: Option<Bytes>,
    rest: ForwardBody,
}

impl Prefixed {
    pub(crate) const fn new(prefix: Bytes, rest: ForwardBody) -> Self {
        Self {
            prefix: Some(prefix),
            rest,
        }
    }
}

impl Body for Prefixed {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        if let Some(prefix) = self.prefix.take() {
            return Poll::Ready(Some(Ok(Frame::data(prefix))));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }
}

fn json(value: &Value) -> Response<ForwardBody> {
    let mut response = Response::new(full(Bytes::from(value.to_string())));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}
