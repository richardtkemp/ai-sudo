//! #3270: what `aisudo --request-rule` and `--revoke-rule` put on the wire.
//! A fake daemon on a scratch socket stands in for the real one.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Output};

/// Run aisudo against a daemon that reads one request and sends `replies`.
/// Returns the request as JSON (Null if the client sent nothing), and the client's result.
fn run(args: &[&str], replies: &[&str]) -> (serde_json::Value, Output) {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("s.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let replies: Vec<String> = replies.iter().map(|r| r.to_string()).collect();
    let out_path = path.clone();
    let daemon = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let mut writer = stream;
        for reply in replies {
            let _ = writeln!(writer, "{reply}");
        }
        line
    });
    let out = Command::new(env!("CARGO_BIN_EXE_aisudo"))
        .args(args)
        .env("AISUDO_SOCKET", &out_path)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    if !daemon.is_finished() {
        // The client never connected (it refused its arguments). Unblock accept().
        let _ = std::os::unix::net::UnixStream::connect(&out_path);
    }
    let line = daemon.join().unwrap();
    let req = if line.trim().is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(&line).unwrap()
    };
    (req, out)
}

const RULE_APPROVED: &[&str] =
    &[r#"{"request_id":"r","decision":"approved","expires_at":"2026-12-05T23:00:00+00:00"}"#];

fn patterns(req: &serde_json::Value) -> Vec<String> {
    req["patterns"]
        .as_array()
        .unwrap_or_else(|| panic!("no patterns in {req}"))
        .iter()
        .map(|p| p.as_str().unwrap().to_string())
        .collect()
}

/// The command from the incident (2026-11-25): given the normal sudo way, without quotes,
/// it became four one-word rules, so any `make ...` ran as root without a tap.
#[test]
fn an_unquoted_command_is_one_pattern_not_one_per_word() {
    let (req, out) = run(
        &[
            "--request-rule",
            "--duration",
            "14400",
            "-r",
            "03:00 foci deploy on the NUC",
            "make",
            "-C",
            "/home/rich/git/foci",
            "update",
        ],
        RULE_APPROVED,
    );
    assert_eq!(req["type"], "temp_rule_request");
    assert_eq!(patterns(&req), vec!["make -C /home/rich/git/foci update"]);
    assert_eq!(req["reason"], "03:00 foci deploy on the NUC");
    assert_eq!(req["duration_seconds"], 14400);
    assert!(out.status.success(), "{out:?}");
}

/// The pattern is rendered exactly as `sudo <same words>` renders the command it later
/// matches, so an argument that needs quoting still matches.
#[test]
fn the_pattern_is_the_command_string_sudo_sends_for_the_same_words() {
    let (req, _) = run(
        &[
            "--request-rule",
            "--duration",
            "60",
            "grep",
            "a b",
            "/etc/x",
        ],
        RULE_APPROVED,
    );
    assert_eq!(patterns(&req), vec!["grep 'a b' /etc/x"]);
}

/// The quoted form that worked before keeps working: a lone argument is used as given.
#[test]
fn a_lone_quoted_argument_is_used_as_given() {
    let (req, _) = run(
        &[
            "--request-rule",
            "--duration",
            "60",
            "make -C /home/rich/git/foci update",
        ],
        RULE_APPROVED,
    );
    assert_eq!(patterns(&req), vec!["make -C /home/rich/git/foci update"]);
}

/// Flags may come in any order before the command; after the command, a word that looks
/// like a flag belongs to the command (`-r` here is make's, not aisudo's reason).
#[test]
fn words_after_the_command_name_belong_to_the_command() {
    let (req, _) = run(
        &[
            "--duration",
            "60",
            "--request-rule",
            "make",
            "-r",
            "--duration",
            "5",
        ],
        RULE_APPROVED,
    );
    assert_eq!(patterns(&req), vec!["make -r --duration 5"]);
    assert!(
        req.get("reason").is_none() || req["reason"].is_null(),
        "{req}"
    );
    assert_eq!(req["duration_seconds"], 60);
}

#[test]
fn double_dash_ends_the_flags() {
    let (req, _) = run(
        &["--request-rule", "--duration", "60", "--", "-weird", "x"],
        RULE_APPROVED,
    );
    assert_eq!(patterns(&req), vec!["-weird x"]);
}

/// An unknown option before the command used to become a pattern of its own.
#[test]
fn an_unknown_option_before_the_command_is_refused_and_nothing_is_sent() {
    let (req, out) = run(
        &["--request-rule", "--duration", "60", "-x", "make"],
        RULE_APPROVED,
    );
    assert!(req.is_null(), "sent {req}");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("-x"), "{err}");
}

#[test]
fn no_command_is_refused_and_nothing_is_sent() {
    let (req, out) = run(&["--request-rule", "--duration", "60"], RULE_APPROVED);
    assert!(req.is_null(), "sent {req}");
    assert!(!out.status.success());
}

#[test]
fn the_client_prints_the_one_pattern_it_asks_for() {
    let (_, out) = run(
        &[
            "--request-rule",
            "--duration",
            "60",
            "make",
            "-C",
            "/x",
            "update",
        ],
        RULE_APPROVED,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("make -C /x update"), "{err}");
}

// ---- --revoke-rule ----

#[test]
fn revoke_sends_the_id_and_reports_what_ended() {
    let (req, out) = run(
        &["--revoke-rule", "3f2a"],
        &[
            r#"{"revoked":[{"id":"3f2a9c00-0000-0000-0000-000000000000","patterns":["make -C /x update"],"expires_at":"2026-12-05T23:00:00+00:00"}]}"#,
        ],
    );
    assert_eq!(req["type"], "revoke_temp_rule");
    assert_eq!(req["id"], "3f2a");
    assert!(out.status.success(), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("make -C /x update"), "{err}");
}

#[test]
fn revoke_all_sends_all() {
    let (req, out) = run(&["--revoke-rule", "all"], &[r#"{"revoked":[]}"#]);
    assert_eq!(req["type"], "revoke_temp_rule");
    assert_eq!(req["id"], "all");
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn a_revoke_the_daemon_refuses_exits_non_zero_with_its_error() {
    let (_, out) = run(
        &["--revoke-rule", "nope"],
        &[r#"{"revoked":[],"error":"no active temp rule matches 'nope'"}"#],
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no active temp rule matches"), "{err}");
}

/// With no id, --revoke-rule lists the active temp rules with their ids and revokes nothing.
#[test]
fn revoke_without_an_id_lists_active_temp_rules_with_ids() {
    let (req, out) = run(
        &["--revoke-rule"],
        &[
            r#"{"allowlist":[],"temp_rules":[{"id":"3f2a9c00-0000-0000-0000-000000000000","patterns":["make -C /x update"],"expires_at":"2026-12-05T23:00:00+00:00"}],"nopasswd_rules":[]}"#,
        ],
    );
    assert_eq!(req["type"], "list_rules");
    assert!(out.status.success(), "{out:?}");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(all.contains("3f2a9c00"), "{all}");
    assert!(all.contains("make -C /x update"), "{all}");
}

/// `sudo -l` shows each temp rule's id, so it can be revoked.
#[test]
fn list_rules_shows_temp_rule_ids() {
    let (_, out) = run(
        &["-l"],
        &[
            r#"{"allowlist":[],"temp_rules":[{"id":"3f2a9c00-0000-0000-0000-000000000000","patterns":["make -C /x update"],"expires_at":"2026-12-05T23:00:00+00:00"}],"nopasswd_rules":[]}"#,
        ],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("3f2a9c00-0000-0000-0000-000000000000"),
        "{stdout}"
    );
}
