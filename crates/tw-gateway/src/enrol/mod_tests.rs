// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

type Res = Result<(), Box<dyn std::error::Error>>;

const ID: &str = "spiffe://example.org/connector";

fn post(enrolment: &Enrolment, path: &str, body: &str, now: SystemTime) -> Result<Bytes, u16> {
    answer(enrolment, &Method::POST, path, body.as_bytes(), now).map_err(|r| r.status.as_u16())
}

/// An enrolment whose SVIDs last 600 s, and one enrolled at `now`:
/// its answer and its key.
fn enrolled(now: SystemTime) -> Result<(Enrolment, Issued, Vec<u8>), Box<dyn std::error::Error>> {
    let (cert, key) = Ca::generate("CA", Duration::from_secs(86_400), now)?;
    let dir = std::env::temp_dir().join(format!("tw-enrol-expiry-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&dir);
    let tokens = Tokens::new(dir);
    let lifetime = Duration::from_secs(600);
    let enrolment = Enrolment::new(Ca::load(&cert, &key)?, tokens.clone(), lifetime)?;
    let token = tokens.issue(ID, Duration::from_secs(60), now)?;
    let key = enrol::new_key()?;
    let csr = b64::encode(&enrol::request(&key)?);
    let body = format!(r#"{{"token":"{token}","csr":"{csr}"}}"#);
    let answer = post(&enrolment, ENROL_PATH, &body, now).map_err(|s| format!("{s}"))?;
    Ok((enrolment, serde_json::from_slice(&answer)?, key))
}

/// A renewal body for `issued`, proven with `key`.
fn renewal(issued: &Issued, key: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let csr = enrol::request(&enrol::new_key()?)?;
    Ok(format!(
        r#"{{"svid":"{}","csr":"{}","proof":"{}"}}"#,
        issued.svid,
        b64::encode(&csr),
        b64::encode(&enrol::sign(key, &csr)?)
    ))
}

#[test]
fn an_expired_svid_does_not_renew() -> Res {
    let now = SystemTime::now();
    let (enrolment, issued, key) = enrolled(now)?;
    assert_eq!(issued.not_after, unix(now) + 600);
    let body = renewal(&issued, &key)?;
    let in_time = now + Duration::from_secs(590);
    assert!(post(&enrolment, RENEW_PATH, &body, in_time).is_ok());
    let late = now + Duration::from_secs(601);
    assert_eq!(post(&enrolment, RENEW_PATH, &body, late), Err(403));
    Ok(())
}
