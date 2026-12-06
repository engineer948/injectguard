# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## 0.1.0 — 2026-12-06

First standalone release, split out of the PC-PORT project (where it was `pc-port-scan`).

- Detector: 65+ rules for AI directives, action and secret requests, hidden HTML/CSS, hidden
  Unicode, base64-smuggled payloads (decoded and rescanned), odd whitespace, invalid UTF-8.
- Second pass on normalized text: invisible characters removed, fullwidth and Cyrillic/Greek
  look-alikes folded, spaced-out letters joined.
- `UntrustedText` / `escape_untrusted` sanitizer.
- `injectguard` CLI with text/JSON output, colors (`--color`, honours `NO_COLOR`), `--fail-on`,
  `--quiet` and an agent `--hook` mode.
- Prebuilt binaries for Linux, macOS (Intel and Apple Silicon) and Windows on every GitHub release.
- `secret.exfiltrate` also catches an indirect object ("send me the API key", "DM us the token").
- Security hardening after a red-team pass: new rules (prompt leaking, jailbreak/safety override,
  "from now on" re-programming, fake end-of-document markers, fake tool/system tags, markdown-image
  and URL exfiltration, env dumps, off-screen CSS, directive rules in 9 more languages); decoded
  rescans of entities, percent/`\u`/`\x` escapes, hex, short base64, markup inside words,
  leetspeak, ROT13 and reversed text; more look-alike folding (math alphabets, circled letters,
  small caps, combining marks); `\n` escapes count as word separators (JSON tool output).
- Fewer false positives: "you are now a member", Android "developer mode" and similar.
- Red-team corpora (`tests/data/`) and a deterministic fuzz test.
- License: MIT (relicensed by the sole author from GPL-3.0-or-later).
