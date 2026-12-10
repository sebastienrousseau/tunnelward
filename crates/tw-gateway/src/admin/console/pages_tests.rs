// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

#[test]
fn file_names_keep_safe_characters_only() {
    assert_eq!(file_name("R-1_a.b"), "R-1_a.b");
    assert_eq!(file_name("../../etc/passwd\"x"), "....etcpasswdx");
    assert_eq!(file_name(".."), "request");
    assert_eq!(file_name("\"\r\n"), "request");
}

#[test]
fn the_form_keeps_what_was_asked_escaped() {
    let form = form("tool=%3Cscript%3E&decision=refused");
    assert!(form.contains("value=\"&lt;script&gt;\""), "{form}");
    assert!(!form.contains("<script>"));
    assert!(form.contains("<option value=\"refused\" selected>"));
    let fields = form.matches("<input ").count() + form.matches("<select ").count();
    assert_eq!(
        form.matches("<label for=").count(),
        fields,
        "every field has a label"
    );
}
