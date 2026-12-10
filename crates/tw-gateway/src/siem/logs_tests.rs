// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn each_event_is_one_record_with_its_time_severity_and_class() {
    let events = [
        json!({"class_uid": 4002, "status_id": 1, "time": 1500}),
        json!({"class_uid": 3002, "status_id": 2, "time": 7}),
    ];
    let body = request("gw", &events);
    let records = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"];
    assert_eq!(records.as_array().map(Vec::len), Some(2));
    assert_eq!(records[0]["timeUnixNano"], "1500000000");
    assert_eq!(records[0]["severityText"], "INFO");
    assert_eq!(records[1]["severityNumber"], 13);
    assert_eq!(records[1]["attributes"][0]["value"]["intValue"], "3002");
    let inner: Value =
        serde_json::from_str(records[0]["body"]["stringValue"].as_str().unwrap()).unwrap();
    assert_eq!(inner, events[0]);
    assert_eq!(
        body["resourceLogs"][0]["resource"]["attributes"][0]["value"]["stringValue"],
        "gw"
    );
}

#[test]
fn logs_follow_the_span_endpoint_rules() {
    let roots = Arc::new(RootCertStore::empty());
    assert!(
        OtlpLogSettings::new("http://127.0.0.1:4318", roots.clone())
            .check()
            .is_ok()
    );
    assert!(
        OtlpLogSettings::new("http://10.0.0.5:4318", roots)
            .check()
            .is_err()
    );
}
