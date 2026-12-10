// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn part(text: &str) -> Result<TargetPart, toml::de::Error> {
    toml::from_str(text)
}

#[test]
fn a_target_is_a_url_or_a_stdio_command() -> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        backend(&part("url = \"http://127.0.0.1:8080\"")?)?,
        Backend::Http(_)
    ));
    let stdio = backend(&part("stdio = [\"server\", \"--flag\"]\nidle_secs = 30")?)?;
    let Backend::Stdio(config) = stdio else {
        return Err("not stdio".into());
    };
    assert_eq!(
        (config.program.as_str(), config.args.as_slice()),
        ("server", &["--flag".to_owned()][..])
    );
    assert_eq!(config.idle, Duration::from_secs(30));
    for bad in [
        "",
        "url = \"http://h:1\"\nstdio = [\"x\"]",
        "stdio = []",
        "url = \"http://h:1\"\nidle_secs = 5",
        "url = \"ftp://h\"",
    ] {
        assert!(backend(&part(bad)?).is_err(), "{bad:?}");
    }
    Ok(())
}
