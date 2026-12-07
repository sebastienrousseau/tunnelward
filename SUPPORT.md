<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Support

Where to take a question, in the order most likely to get you an answer.

## Before opening anything

Run the built-in checks; they answer most questions about a setup:

```sh
tunnelward --version
tunnelward doctor --config gateway.toml      # this machine and the file
tunnelward config check connector.toml       # every problem in a file
```

The [troubleshooting chapter](docs/manual/08-troubleshooting.md) maps
each error id (`TW-…`) to its cause, and so does
[docs/errors.md](docs/errors.md).

## Documentation

| You want | Read |
| :--- | :--- |
| Install, configuration, quick start | [README.md](README.md) |
| The user manual | [docs/manual/](docs/manual/README.md) |
| How it fits together | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Why it works that way | [docs/adr/](docs/adr/README.md) |
| Contributing and toolchain | [DEVELOPMENT.md](DEVELOPMENT.md) |
| Threat model and review scope | [docs/security/](docs/security/THREAT-MODEL.md) |
| Support periods and MSRV | [docs/POLICIES.md](docs/POLICIES.md) |

## Questions, bugs and feature requests

Open a [GitHub issue](https://github.com/sebastienrousseau/tunnelward/issues),
using a template when one fits. A good bug report includes:

- `tunnelward --version`, and which side failed: gateway or connector
- the exact command, and the configuration with secrets removed
- the error id and the log lines around it
- what you expected and what happened
- the operating system, and how it runs (binary, container, Helm chart)

Check what you attach: an audit log holds pseudonyms, not addresses, but
a configuration file can name hosts and paths you would rather not
publish, and a pasted shell history can hold a token.

## Security

**Do not open a public issue for a vulnerability.** Report it privately
as [SECURITY.md](SECURITY.md) describes.

## Response expectations

Tunnelward has one maintainer. Issues are read within a week; security
reports are acknowledged within 72 hours ([SECURITY.md](SECURITY.md)).
Support agreements with response times are planned from 0.1.0
([docs/POLICIES.md](docs/POLICIES.md)); until then there is none.
