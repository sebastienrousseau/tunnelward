// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

type Res = Result<(), Box<dyn std::error::Error>>;

const ID: &str = "spiffe://example.org/connector";

fn ca() -> Result<Ca, EnrolError> {
    let (cert, key) = Ca::generate("Test CA", Duration::from_secs(86_400), SystemTime::now())?;
    Ca::load(&cert, &key)
}

#[test]
fn a_request_yields_its_key_and_the_issued_svid_names_the_id() -> Res {
    let ca = ca()?;
    let key = new_key()?;
    let wanted = requested_key(&request(&key)?)?;
    let now = SystemTime::now();
    let svid = ca.issue(ID, &wanted, Duration::from_secs(3600), now)?;
    assert_eq!(crate::spiffe_id(&svid)?, ID);
    assert_eq!(public_key(&svid), Some(wanted.as_slice()));
    assert!(key_matches(&svid, &key));
    assert!(!key_matches(&svid, &new_key()?));
    assert_eq!(validity(&svid), Some((unix(now)? - 60, unix(now)? + 3600)));
    Ok(())
}

#[test]
fn the_ca_key_must_match_its_certificate() -> Res {
    let (cert, _) = Ca::generate("A", Duration::from_secs(60), SystemTime::now())?;
    assert_eq!(
        Ca::load(&cert, &new_key()?).err(),
        Some(EnrolError::KeyMismatch)
    );
    Ok(())
}

#[test]
fn only_spiffe_ids_and_p256_points_are_issued() -> Res {
    let ca = ca()?;
    let key = requested_key(&request(&new_key()?)?)?;
    let hour = Duration::from_secs(3600);
    let now = SystemTime::now();
    assert_eq!(
        ca.issue("https://x", &key, hour, now),
        Err(EnrolError::NotSpiffe)
    );
    assert!(ca.issue(ID, &key[1..], hour, now).is_err());
    Ok(())
}
