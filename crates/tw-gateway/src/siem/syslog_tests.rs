// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use serde_json::json;

#[test]
fn times_are_rfc3339_utc() {
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
    assert_eq!(rfc3339(1_795_787_375_042), "2026-11-27T13:49:35.042Z");
}

#[test]
fn a_frame_is_octet_counted_rfc5424_with_the_event_as_message() {
    let mut settings = SyslogSettings::new("127.0.0.1:514", None);
    settings.hostname = Some("gw-1".into());
    let event = json!({"class_uid": 4002, "status_id": 2, "time": 0});
    let frame = String::from_utf8(frame(&settings, &event, 7)).unwrap();
    let (length, message) = frame.split_once(' ').unwrap();
    assert_eq!(length.parse::<usize>().unwrap(), message.len());
    assert_eq!(
        message,
        format!("<108>1 1970-01-01T00:00:00.000Z gw-1 tunnelward 7 ocsf-4002 - {event}")
    );
    let ok = json!({"class_uid": 6003, "status_id": 1, "time": 0});
    let info = String::from_utf8(super::frame(&settings, &ok, 7)).unwrap();
    assert!(
        info.contains(" <110>1 ") && info.contains(" ocsf-6003 "),
        "{info}"
    );
}

#[test]
fn plain_tcp_stays_on_the_machine_and_fields_are_checked() {
    for address in ["127.0.0.1:514", "[::1]:514", "localhost:514"] {
        assert!(
            SyslogSettings::new(address, None).check().is_ok(),
            "{address}"
        );
    }
    for address in ["10.0.0.5:514", "siem.example.org:514", "127.0.0.1", "x y"] {
        assert!(
            SyslogSettings::new(address, None).check().is_err(),
            "{address}"
        );
    }
    let mut bad = SyslogSettings::new("127.0.0.1:514", None);
    bad.app_name = "two words".into();
    assert!(bad.check().is_err());
    let mut bad = SyslogSettings::new("127.0.0.1:514", None);
    bad.facility = 24;
    assert!(bad.check().is_err());
}
