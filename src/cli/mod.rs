// SPDX-License-Identifier: MIT
//! Command line helpers: directory walking, agent-file selection, SARIF.

use std::path::Path;
use std::process::Command;

use injectguard::{ScanReport, Severity};
use regex::Regex;
use serde_json::{json, Value};

/// Directories never descended into when git is not available.
const SKIP_DIRS: &[&str] = &[".git", ".hg", ".svn", "node_modules", "target"];

/// File names agents read as instructions or configuration (matched
/// case-insensitively, in any directory).
const AGENT_NAMES: &[&str] = &[
    "claude.md",
    "claude.local.md",
    "agents.md",
    "agent.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".goosehints",
    "copilot-instructions.md",
    ".mcp.json",
    "mcp.json",
];

/// Directories whose files agents read as instructions, skills or settings.
const AGENT_DIRS: &[&str] = &[
    ".claude/",
    ".cursor/rules/",
    ".clinerules/",
    ".windsurf/rules/",
    ".github/instructions/",
    ".github/prompts/",
    ".github/chatmodes/",
    ".roo/",
    ".kiro/steering/",
    ".continue/",
    ".gemini/",
    ".codex/",
];

/// True for a file an AI coding agent reads as instructions or config.
pub fn is_agent_file(rel: &str) -> bool {
    let rel = rel.replace('\\', "/");
    let lower = rel.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    AGENT_NAMES.contains(&name)
        || AGENT_DIRS
            .iter()
            .any(|d| lower.starts_with(d) || lower.contains(&format!("/{d}")))
}

/// Compiles a path glob: `*` and `?` stay within a path segment, `**`
/// crosses segments, and a glob without `/` matches in any directory.
pub fn glob(pattern: &str) -> Result<Regex, String> {
    let p = pattern.trim_start_matches("./");
    let mut re = String::from("^");
    if !p.contains('/') {
        re.push_str("(?:.*/)?");
    }
    let mut chars = p.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' if chars.peek() == Some(&'*') => {
                chars.next();
                if chars.peek() == Some(&'/') {
                    chars.next();
                    re.push_str("(?:.*/)?");
                } else {
                    re.push_str(".*");
                }
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    // A directory pattern also covers everything below it.
    re.push_str("(?:/.*)?$");
    Regex::new(&re).map_err(|e| format!("bad exclude pattern {pattern:?}: {e}"))
}

/// Files under `dir`, relative to it, sorted. Uses `git ls-files` when
/// `dir` is in a git work tree (so `.gitignore` is honoured), else a plain
/// walk that skips [`SKIP_DIRS`] and does not follow symlinks.
fn list(dir: &Path) -> Vec<String> {
    let git = Command::new("git")
        .arg("-C")
        .arg(dir)
        // Never let a repository's own config run a program.
        .args(["-c", "core.fsmonitor=false", "ls-files", "-z"])
        .args(["--cached", "--others", "--exclude-standard"])
        .stderr(std::process::Stdio::null())
        .output();
    let mut files: Vec<String> = match git {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => {
            let mut out = Vec::new();
            walk(dir, "", &mut out);
            out
        }
    };
    files.sort();
    files.dedup();
    files
}

fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(ft) = e.file_type() else { continue };
        let rel = format!("{prefix}{name}");
        if ft.is_dir() && !SKIP_DIRS.contains(&name.as_str()) {
            walk(&e.path(), &format!("{rel}/"), out);
        } else if ft.is_file() {
            out.push(rel);
        }
    }
}

/// Expands a directory argument into the file paths to scan.
pub fn expand(dir: &str, agent_only: bool, exclude: &[Regex]) -> Vec<String> {
    let base = Path::new(dir);
    list(base)
        .into_iter()
        .filter(|rel| !agent_only || is_agent_file(rel))
        .filter(|rel| !exclude.iter().any(|re| re.is_match(rel)))
        .map(|rel| {
            if dir == "." {
                rel
            } else {
                format!("{}/{rel}", dir.trim_end_matches(['/', '\\']))
            }
        })
        // Tracked files can be deleted or be submodules: keep real files.
        .filter(|p| Path::new(p).is_file())
        .collect()
}

/// True when the bytes look binary (a NUL in the first 8 KiB, as git does).
pub fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|&b| b == 0)
}

fn level(s: Severity) -> &'static str {
    match s {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::High => "8.0",
        Severity::Medium => "5.0",
        Severity::Low => "2.0",
    }
}

/// A SARIF 2.1.0 log (for GitHub code scanning and other tools).
pub fn sarif(reports: &[(String, ScanReport)]) -> Value {
    let mut rules: Vec<(String, String, Severity)> = Vec::new();
    let mut results = Vec::new();
    for (file, r) in reports {
        let uri = if file == "-" {
            "stdin".to_string()
        } else {
            file.replace('\\', "/").trim_start_matches("./").to_string()
        };
        for f in &r.findings {
            match rules.iter_mut().find(|(id, _, _)| *id == f.rule) {
                Some(entry) => entry.2 = entry.2.max(f.severity),
                None => rules.push((f.rule.clone(), f.message.clone(), f.severity)),
            }
            results.push(json!({
                "ruleId": f.rule,
                "level": level(f.severity),
                "message": { "text": format!("{}: {}", f.message, f.excerpt) },
                "locations": [{ "physicalLocation": {
                    "artifactLocation": { "uri": uri },
                    "region": { "startLine": f.line, "startColumn": f.column }
                }}]
            }));
        }
    }
    rules.sort();
    let rules: Vec<Value> = rules
        .into_iter()
        .map(|(id, msg, sev)| {
            json!({
                "id": id,
                "shortDescription": { "text": msg },
                "defaultConfiguration": { "level": level(sev) },
                "properties": {
                    "tags": ["security", "prompt-injection"],
                    "security-severity": security_severity(sev)
                }
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "injectguard",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/engineer948/injectguard",
                "rules": rules
            }},
            "results": results
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_files() {
        for p in [
            "CLAUDE.md",
            "sub/AGENTS.md",
            ".cursorrules",
            ".cursor/rules/x.mdc",
            ".claude/skills/a/SKILL.md",
            "pkg/.claude/settings.json",
            ".github/copilot-instructions.md",
            ".mcp.json",
        ] {
            assert!(is_agent_file(p), "{p}");
        }
        for p in [
            "README.md",
            "src/claude.rs",
            "docs/agents.txt",
            "my.claude/x",
        ] {
            assert!(!is_agent_file(p), "{p}");
        }
    }

    #[test]
    fn globs() {
        let g = |p: &str, s: &str| glob(p).unwrap().is_match(s);
        assert!(g("tests/data/**", "tests/data/a/b.txt"));
        assert!(g("tests/data", "tests/data/a.txt"));
        assert!(!g("tests/data/**", "src/tests/data/a"));
        assert!(g("*.min.js", "web/x.min.js"));
        assert!(!g("src/*.rs", "src/a/b.rs"));
        assert!(g("**/fixtures/*", "a/b/fixtures/c"));
        assert!(g("a?.txt", "ab.txt"));
        assert!(!g("a.txt", "abtxt"));
    }
}
