//! `check-commits` skips commits older than the one that added this file because other repositories
//! pin that published history.

use std::process::Command;

const SELF: &str = "xtask/src/commits.rs";

const AGENT_KEYS: &[&str] = &[
    "co-authored-by",
    "assisted-by",
    "generated-by",
    "claude-session",
];
const AGENT_NAMES: &[&str] = &[
    "claude",
    "anthropic",
    "codex",
    "openai",
    "copilot",
    "cursor",
    "gemini",
];

pub fn check(revisions: &[String]) -> Result<(), String> {
    if revisions.is_empty() {
        return Err("usage: xtask check-commits <git log revisions, e.g. origin/dev..HEAD>".into());
    }
    let mut command = Command::new("git");
    command
        .args(["log", "--no-merges", "--format=%H%x00%B%x1e"])
        .args(revisions);
    if let Some(start) = baseline()? {
        println!(
            "skipping commits older than {}",
            &start[..start.len().min(12)]
        );
        command.arg("--not").arg(format!("{start}^@"));
    }
    let output = command.output().map_err(|err| format!("git: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "git log: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let log = String::from_utf8_lossy(&output.stdout);
    let mut problems = Vec::new();
    let mut count = 0;
    for record in log.split('\x1e').map(str::trim).filter(|r| !r.is_empty()) {
        let (hash, message) = record.split_once('\0').unwrap_or((record, ""));
        count += 1;
        for problem in message_problems(message) {
            problems.push(format!("{}: {problem}", &hash[..hash.len().min(12)]));
        }
    }
    println!("checked {count} commit messages");
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

/// The oldest commit reachable from HEAD that added this file.
fn baseline() -> Result<Option<String>, String> {
    let output = Command::new("git")
        .args(["log", "--diff-filter=A", "--format=%H", "HEAD", "--"])
        .arg(format!(":(top){SELF}"))
        .output()
        .map_err(|err| format!("git: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "git log: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .last()
        .map(str::to_owned))
}

fn message_problems(message: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut lines = message.lines();
    if lines.next().unwrap_or_default().trim().is_empty() {
        problems.push("commit subject is empty".into());
    }
    for line in lines {
        if credits_an_agent(line) {
            problems.push(format!("`{line}` credits or links a coding agent"));
        }
    }
    for line in message.lines() {
        for (name, kind) in crate::internal_marks::internal_marks(line) {
            problems.push(format!("`{name}` is {kind}; say what it is or measured"));
        }
    }
    problems.extend(crate::module_marks::message_problems(message));
    problems
}

fn credits_an_agent(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    if let Some((key, value)) = lower.split_once(':')
        && !key.contains(' ')
    {
        if AGENT_KEYS.contains(&key) {
            return true;
        }
        if AGENT_NAMES.iter().any(|name| value.contains(name)) {
            return true;
        }
    }
    lower.starts_with("generated with") || lower.contains("noreply@anthropic.com")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_baseline_is_a_commit_that_has_this_file() {
        let start = baseline()
            .unwrap()
            .expect("HEAD has this file, so some commit added it");
        let shown = Command::new("git")
            .args(["cat-file", "-e", &format!("{start}:{SELF}")])
            .status()
            .unwrap();
        assert!(shown.success());
    }

    #[test]
    fn subjects_do_not_require_a_type_or_scope() {
        for subject in [
            "Show how to reproduce failed commit checks",
            "放宽提交标题格式限制",
            "fix: keep the queue whole",
            "fix(tun): keep the queue whole",
            "feat(mitm)!: drop the old rewrite form",
            "docs(agents, ci): name the weekly checks",
            "Revert \"fix(proxy): keep the AnyTLS session connection whole under a lock\"",
        ] {
            assert!(message_problems(subject).is_empty(), "{subject}");
        }
    }

    #[test]
    fn empty_subjects_are_reported() {
        for message in ["", " \t", "\n\nBody only"] {
            assert_eq!(message_problems(message), ["commit subject is empty"]);
        }
    }

    #[test]
    fn agent_trailers_are_reported() {
        for line in [
            "Co-authored-by: Someone <someone@example.com>",
            "Claude-Session: https://example.com/session",
            "Generated with an assistant",
            "Reviewed-by: Codex",
        ] {
            let found = message_problems(&format!("Keep the queue whole\n\n{line}"));
            assert_eq!(found.len(), 1, "{line}: {found:?}");
            assert!(found[0].contains("credits or links a coding agent"));
        }
    }

    #[test]
    fn internal_names_in_a_message_are_reported() {
        for (line, kind) in crate::internal_marks::tests::INTERNAL_LINES {
            let found = message_problems(&format!("fix(tun): keep the queue whole\n\n{line}\n"));
            assert_eq!(found.len(), 1, "{line}: {found:?}");
            assert!(found[0].contains(kind), "{line}: {found:?}");
        }
        for (line, _) in crate::internal_marks::tests::INTERNAL_LINES {
            assert_eq!(
                message_problems(&format!("fix(tun): {line}")).len(),
                1,
                "{line}"
            );
        }
    }

    #[test]
    fn a_module_link_in_a_message_is_reported() {
        let link = crate::module_marks::tests::MODULE_LINK;
        let found = message_problems(&format!(
            "fix(mitm): keep the queue whole\n\nSeen with {link}.\n"
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with(&format!("`{link}` links a module")),
            "{found:?}"
        );
    }

    #[test]
    fn a_published_module_mark_in_a_message_is_reported() {
        let marker = crate::module_marks::MARKERS[0];
        for message in [
            format!("fix(mitm): read the {} header", marker.to_uppercase()),
            format!("fix(mitm): keep the queue whole\n\nSeen with a {marker} sample.\n"),
        ] {
            let found = message_problems(&message);
            assert_eq!(found.len(), 1, "{message}: {found:?}");
            assert!(found[0].starts_with(&format!("`{marker}`")), "{found:?}");
        }
    }

    #[test]
    fn messages_with_names_shaped_like_internal_ones_pass() {
        for line in crate::internal_marks::tests::PUBLIC_LINES {
            let message = format!("fix(tun): keep the queue whole\n\n{line}\n");
            assert_eq!(message_problems(&message), Vec::<String>::new(), "{line}");
        }
    }

    #[test]
    fn ordinary_body_lines_pass() {
        for line in [
            "The cursor in the ring buffer now wraps: it no longer reads past the end.",
            "Measured on the Linux VM: 5 rounds, the same as main.",
            "Refs: crates/tun/src/queue.rs",
        ] {
            assert!(!credits_an_agent(line), "{line}");
        }
    }
}
