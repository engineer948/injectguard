# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## 0.1.0 — unreleased

First standalone release, split out of the PC-PORT project (where it was `pc-port-scan`).

- Detector: 50+ rules for AI directives, action and secret requests, hidden HTML/CSS, hidden
  Unicode, base64-smuggled payloads (decoded and rescanned), odd whitespace, invalid UTF-8.
- Second pass on normalized text: invisible characters removed, fullwidth and Cyrillic/Greek
  look-alikes folded, spaced-out letters joined.
- `UntrustedText` / `escape_untrusted` sanitizer.
- `injectguard` CLI with text/JSON output, `--fail-on`, `--quiet` and an agent `--hook` mode.
- `secret.exfiltrate` also catches an indirect object ("send me the API key", "DM us the token").
- License: MIT (relicensed by the sole author from GPL-3.0-or-later).
