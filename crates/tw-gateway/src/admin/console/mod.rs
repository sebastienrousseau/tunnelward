// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

//! The console: read-only HTML pages on the admin listener, behind the
//! admin API's own check (a bearer token, or loopback only without one).
//!
//! | Path | Page |
//! | :--- | :--- |
//! | `/console` | readiness, connectors and their routes, dark targets, the audit log |
//! | `/console/audit?...` | the search form and the newest matching entries |
//! | `/console/request?id=<id>` | one request's entry, with its dispute bundle |
//! | `/console/dispute?id=<id>` | that bundle, `tunnelward-dispute/1`, to download |
//!
//! Searches verify the whole log first ([`tunnelward_audit::search`]),
//! off the async runtime, at most [`AdminConfig::console_searches`] at a
//! time; the console changes nothing and runs no script.

mod html;
mod pages;

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use http::StatusCode;
use tunnelward_audit::dispute;
use tunnelward_audit::search::{self, Query};

use super::{AdminConfig, Answer};
use crate::Gateway;
use html::{Page, field, problem, respond};

/// Hits a console search shows when it names no limit.
const DEFAULT_LIMIT: usize = 50;

/// One search slot, given back when dropped.
struct Slot<'a>(&'a AdminConfig);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.searching.fetch_sub(1, Ordering::AcqRel);
    }
}

impl AdminConfig {
    fn slot(&self) -> Option<Slot<'_>> {
        let max = self.console_searches.max(1);
        let mut now = self.searching.load(Ordering::Acquire);
        while now < max {
            match self.searching.compare_exchange_weak(
                now,
                now + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Slot(self)),
                Err(seen) => now = seen,
            }
        }
        None
    }
}

/// What a search needs from the log, owned, for a blocking task.
struct Log {
    path: PathBuf,
    keys: Vec<Vec<u8>>,
}

fn bad_query() -> Answer {
    problem(
        StatusCode::BAD_REQUEST,
        Page::Audit,
        "Audit log",
        "A search field is not valid.",
    )
}

/// Field `key` of `text` as an RFC 3339 time, in milliseconds.
fn time(text: &str, key: &str) -> Result<Option<u64>, ()> {
    let Some(value) = field(text, key)? else {
        return Ok(None);
    };
    tunnelward_attest::parse_rfc3339(value.trim())
        .map(|secs| Some(secs.saturating_mul(1000)))
        .ok_or(())
}

/// Field `key` of `text` as a number.
fn number<T: std::str::FromStr>(text: &str, key: &str) -> Result<Option<T>, ()> {
    let Some(value) = field(text, key)? else {
        return Ok(None);
    };
    value.trim().parse().map(Some).map_err(|_| ())
}

/// The search the form asks for: `Err` when a field does not parse.
fn query(text: &str) -> Result<Query, ()> {
    let mut query = Query::default();
    for (key, slot) in [
        ("request", &mut query.request_id),
        ("decision", &mut query.decision),
        ("tool", &mut query.tool),
        ("finding", &mut query.finding),
        ("client", &mut query.client_id),
        ("path", &mut query.path),
        ("error", &mut query.error),
    ] {
        *slot = field(text, key)?;
    }
    query.min_risk = number(text, "min_risk")?;
    query.since = time(text, "since")?;
    query.until = time(text, "until")?;
    query.limit = number(text, "limit")?.unwrap_or(DEFAULT_LIMIT);
    Ok(query)
}

impl Gateway {
    /// Answers a `GET` under `/console`.
    pub(super) async fn console(&self, admin: &AdminConfig, path: &str, query: &str) -> Answer {
        match path {
            "/console" | "/console/" => self.overview(),
            "/console/style.css" => respond(
                StatusCode::OK,
                "text/css; charset=utf-8",
                html::STYLE.into(),
            ),
            "/console/audit" => self.audit_page(admin, query).await,
            "/console/request" => self.request_page(admin, query).await,
            "/console/dispute" => self.dispute_download(admin, query).await,
            _ => problem(
                StatusCode::NOT_FOUND,
                Page::Overview,
                "Not found",
                "There is no such page.",
            ),
        }
    }

    fn log(&self) -> Option<Log> {
        let sink = self.inner.config.audit.as_ref()?;
        Some(Log {
            path: sink.path().to_owned(),
            keys: sink.public_keys(),
        })
    }

    fn overview(&self) -> Answer {
        let inventory = self.inventory(super::Redaction::Internal);
        let ready = self.inner.ready.load(Ordering::Acquire);
        let body = pages::overview(
            &inventory,
            ready,
            &self.dark_labels(),
            self.log().as_ref().map(|l| (&l.path, l.keys.len())),
        );
        html::page(Page::Overview, "Overview", &body)
    }

    /// Runs `query` on the log off the runtime; the page for a log that
    /// cannot be searched, or for too many searches at once.
    async fn search(
        &self,
        admin: &AdminConfig,
        query: Query,
        page: Page,
    ) -> Result<search::Found, Answer> {
        let Some(log) = self.log() else {
            return Err(problem(
                StatusCode::NOT_FOUND,
                page,
                "Audit log",
                "This gateway keeps no audit log ([audit] is not set).",
            ));
        };
        let Some(_slot) = admin.slot() else {
            return Err(problem(
                StatusCode::SERVICE_UNAVAILABLE,
                page,
                "Audit log",
                "Other searches are running; try again shortly.",
            ));
        };
        let ran =
            tokio::task::spawn_blocking(move || search::search(&log.path, &log.keys, &query)).await;
        match ran {
            Ok(Ok(found)) => Ok(found),
            Ok(Err(why)) => Err(problem(StatusCode::CONFLICT, page, "Audit log", &why)),
            Err(_) => Err(problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                page,
                "Audit log",
                "The search stopped.",
            )),
        }
    }

    async fn audit_page(&self, admin: &AdminConfig, text: &str) -> Answer {
        let Ok(query) = query(text) else {
            return bad_query();
        };
        let form = pages::form(text);
        match self.search(admin, query, Page::Audit).await {
            Ok(found) => html::page(
                Page::Audit,
                "Audit log",
                &format!("{form}{}", pages::results(&found)),
            ),
            Err(answer) => answer,
        }
    }

    async fn request_page(&self, admin: &AdminConfig, text: &str) -> Answer {
        let Ok(Some(id)) = field(text, "id") else {
            return bad_query();
        };
        let mut query = Query::default();
        query.request_id = Some(id.clone());
        query.limit = 1;
        match self.search(admin, query, Page::Audit).await {
            Ok(found) => match found.hits.first() {
                Some(hit) => html::page(Page::Audit, &format!("Request {id}"), &pages::detail(hit)),
                None => problem(
                    StatusCode::NOT_FOUND,
                    Page::Audit,
                    "Audit log",
                    &format!("The log has no request {id}."),
                ),
            },
            Err(answer) => answer,
        }
    }

    async fn dispute_download(&self, admin: &AdminConfig, text: &str) -> Answer {
        let (Ok(Some(id)), Some(log)) = (field(text, "id"), self.log()) else {
            return bad_query();
        };
        let Some(_slot) = admin.slot() else {
            return problem(
                StatusCode::SERVICE_UNAVAILABLE,
                Page::Audit,
                "Dispute bundle",
                "Other searches are running; try again shortly.",
            );
        };
        let made = tokio::task::spawn_blocking(move || {
            let bundle = dispute::bundle(&log.path, &id, None)?;
            dispute::check(&bundle, &log.keys)?;
            serde_json::to_vec_pretty(&bundle)
                .map(|b| (id, b))
                .map_err(|e| e.to_string())
        })
        .await;
        match made {
            Ok(Ok((id, body))) => {
                let mut answer = respond(StatusCode::OK, "application/json", body);
                let name = pages::file_name(&id);
                if let Ok(value) = http::HeaderValue::from_str(&format!(
                    "attachment; filename=\"dispute-{name}.json\""
                )) {
                    answer
                        .headers_mut()
                        .insert(http::header::CONTENT_DISPOSITION, value);
                }
                answer
            }
            Ok(Err(why)) => problem(StatusCode::CONFLICT, Page::Audit, "Dispute bundle", &why),
            Err(_) => problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                Page::Audit,
                "Dispute bundle",
                "Making the bundle stopped.",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_beyond_the_limit_wait_for_a_slot() {
        let mut admin = AdminConfig {
            console_searches: 1,
            ..AdminConfig::default()
        };
        let first = admin.slot();
        assert!(first.is_some());
        assert!(admin.slot().is_none(), "one at a time");
        drop(first);
        assert!(admin.slot().is_some(), "the slot is given back");
        admin.console_searches = 0;
        assert!(admin.slot().is_some(), "0 means 1");
    }
}
