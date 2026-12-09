# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## 0.2.0 — 2026-12-09

Theme: scan a repository, not just a string. No new dependencies.

- `injectguard DIR` scans a directory recursively. Inside a git work tree it uses `git ls-files`,
  so git-ignored files are skipped; elsewhere it skips `.git`, `node_modules` and `target`.
  Binary files are skipped. Only files with findings are listed, plus a summary line.
- `--agent-files`: scan only the files AI coding agents read as instructions or config
  (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/`, `.claude/`, `.mcp.json`, ...).
- `--format sarif` (SARIF 2.1.0) for GitHub code scanning; `--format json` (same as `--json`).
- GitHub Action (`uses: engineer948/injectguard@v0.2.0`): downloads the release binary, verifies
  its checksum, fails the job on findings and uploads SARIF so findings appear in pull requests.
- Settings file `.injectguard.json` (or `--config`): `disable` rules, re-grade `severity`,
  `exclude` path globs, opt-in `inline_ignore` (`injectguard:ignore <rule-id>` markers; no
  blanket form).
- Library: `Scanner` and `Config` for the same settings in code; `Severity` implements
  `Deserialize`.
- **Breaking:** `Category`, `Finding` and `ScanReport` are `#[non_exhaustive]`, so later releases
  can add categories and fields without breaking your code. A `match` on `Category` needs a
  `_ =>` arm.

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
