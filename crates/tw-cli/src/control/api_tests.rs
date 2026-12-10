// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn each_request_maps_to_one_action_and_its_least_role() {
    let get = Method::GET;
    let post = Method::POST;
    assert_eq!(
        route(&get, "/v1/bundles", None),
        Some((Action::Bundles, Role::Viewer))
    );
    assert_eq!(
        route(&get, "/v1/fleet", None),
        Some((Action::Fleet, Role::Viewer))
    );
    assert_eq!(
        route(&post, "/v1/policy", None),
        Some((Action::Publish, Role::Operator))
    );
    assert_eq!(
        route(&post, "/v1/rollback", Some("to=3")),
        Some((Action::Rollback(Some(3)), Role::Admin))
    );
    assert_eq!(
        route(&post, "/v1/rollback", Some("to=x")),
        Some((Action::Rollback(None), Role::Admin))
    );
    assert_eq!(route(&get, "/v1/policy", None), None);
    assert_eq!(route(&post, "/v1/bundles", None), None);
}
