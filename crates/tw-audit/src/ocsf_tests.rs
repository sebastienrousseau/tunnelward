// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn line(body: &str) -> String {
    format!(
        r#"{{"seq":4,"prev":"{}","time":1700000000000,{body}}}"#,
        crate::GENESIS
    )
}

#[test]
fn a_refused_post_is_a_denied_http_activity() {
    let text = line(
        r#""kind":"request","request_id":"R1","method":"POST","host":"api.example","path":"/mcp","client":"ab","evidence":"declared","decision":"refused","error":"TW-I004","status":429,"bytes":10,"elapsed_us":2500"#,
    );
    let event = event(&text).unwrap();
    assert_eq!(event["class_uid"], 4002);
    assert_eq!(event["activity_id"], 6);
    assert_eq!(event["type_uid"], 400_206);
    assert_eq!(event["action_id"], 2);
    assert_eq!(event["status_id"], 2);
    assert_eq!(event["status_detail"], "TW-I004");
    assert_eq!(event["metadata"]["uid"], "R1");
    assert_eq!(event["metadata"]["sequence"], 4);
    assert_eq!(event["http_request"]["url"]["hostname"], "api.example");
    assert_eq!(event["src_endpoint"]["uid"], "ab");
    assert_eq!(event["duration"], 2);
}

#[test]
fn a_requests_risk_reaches_the_siem() {
    let text = line(
        r#""kind":"request","request_id":"R2","method":"POST","path":"/mcp","client":"ab","evidence":"declared","decision":"forwarded","status":200,"bytes":10,"elapsed_us":900,"risk":82,"risk_signals":["new_client","burst"]"#,
    );
    let event = event(&text).unwrap();
    assert_eq!(event["unmapped"]["risk"], 82);
    assert_eq!(event["unmapped"]["risk_signals"][1], "burst");
}

#[test]
fn who_a_request_acted_for_and_what_its_result_held_reach_the_siem() {
    let text = line(
        r#""kind":"request","request_id":"R3","method":"POST","path":"/mcp","client":"ab","evidence":"declared","decision":"forwarded","status":200,"bytes":10,"elapsed_us":900,"subject":"s1","subject_kind":"user","actors":["a1","a2"],"result_findings":[{"tool":"fetch","kind":"instructions","at":"/content/0/text","withheld":true}]"#,
    );
    let unmapped = &event(&text).unwrap()["unmapped"];
    assert_eq!(unmapped["subject"], "s1");
    assert_eq!(unmapped["subject_kind"], "user");
    assert_eq!(unmapped["actors"][1], "a2");
    assert_eq!(unmapped["result_findings"][0]["kind"], "instructions");
}

#[test]
fn admin_actions_are_api_activity_and_marks_are_skipped() {
    let text =
        line(r#""kind":"admin","action":"dark","target":"route=pay","changed":true,"peer":"cd""#);
    let event = event(&text).unwrap();
    assert_eq!(event["class_uid"], 6003);
    assert_eq!(event["api"]["operation"], "dark");
    assert!(event["actor"].get("user").is_none());
    let by = line(
        r#""kind":"admin","action":"publish","target":"bundle=2","changed":true,"peer":"cd","actor":"ops-7""#,
    );
    assert_eq!(super::event(&by).unwrap()["actor"]["user"]["uid"], "ops-7");
    assert!(super::event(&line(r#""kind":"checkpoint","key":"k","sig":"s""#)).is_none());
    assert!(super::event(&line(r#""kind":"gap","dropped":3"#)).is_none());
    assert!(super::event("nonsense").is_none());
    assert_eq!(http_activity("PATCH"), 99);
    assert_eq!(http_activity("GET"), 3);
}

#[test]
fn registrations_are_authentication_logons() {
    let text = line(
        r#""kind":"registration","decision":"refused","error":"TW-R003","reason":"the certificate is spiffe://a/x","peer":"ef","certificate":"spiffe://a/x","spiffe_id":"spiffe://a/y","routes":["pay"]"#,
    );
    let event = event(&text).unwrap();
    assert_eq!(event["class_uid"], 3002);
    assert_eq!(event["type_uid"], 300_201);
    assert_eq!(event["status_id"], 2);
    assert_eq!(event["status_detail"], "TW-R003");
    assert_eq!(event["user"]["uid"], "spiffe://a/x");
    assert_eq!(event["src_endpoint"]["uid"], "ef");
    assert_eq!(event["unmapped"]["spiffe_id"], "spiffe://a/y");
    assert_eq!(event["unmapped"]["routes"][0], "pay");
    let accepted =
        line(r#""kind":"registration","decision":"accepted","certificate":"spiffe://a/x""#);
    let event = super::event(&accepted).unwrap();
    assert_eq!(event["status_id"], 1);
    assert!(event.get("status_detail").is_none() && event.get("src_endpoint").is_none());
}

#[test]
fn a_call_on_a_computer_is_an_api_activity() {
    let refused = event(&line(
        r#""kind":"tool","agent":"Codex","tool":"send","digest":"ab","decision":"refused","why":"no""#,
    ))
    .unwrap();
    assert_eq!(
        (&refused["class_uid"], &refused["status_id"]),
        (&json!(6003), &json!(2))
    );
    assert_eq!(refused["api"]["operation"], "send");
    assert_eq!(refused["status_detail"], "no");
}
