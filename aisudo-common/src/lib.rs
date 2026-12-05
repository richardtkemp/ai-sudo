use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Request mode: PAM (just approve/deny) or Exec (approve then execute).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestMode {
    Pam,
    Exec,
    /// `Exec`, for a request that carries [`SudoRequest::run_as`] (#2799).
    ///
    /// A separate mode because serde ignores unknown fields: a daemon that predates
    /// `run_as` would read `{"mode":"exec","run_as":"rich"}` as a plain root request and
    /// run the command as ROOT. It cannot parse this variant, so it refuses the whole
    /// request. The work Mac has run a new CLI against an older daemon, so this is real.
    ExecAs,
}

impl RequestMode {
    /// True when the daemon itself runs the command once approved.
    pub fn daemon_runs(self) -> bool {
        matches!(self, RequestMode::Exec | RequestMode::ExecAs)
    }
}

/// Request sent from the PAM module or CLI wrapper to the daemon over the Unix socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SudoRequest {
    pub user: String,
    pub command: String,
    pub cwd: String,
    pub pid: u32,
    #[serde(default = "default_mode")]
    pub mode: RequestMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Base64-encoded stdin data captured from pipe/heredoc (None if stdin was a terminal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
    /// Skip NOPASSWD check (set on retry after sudo -n fails).
    #[serde(default)]
    pub skip_nopasswd: bool,
    /// Override timeout for this specific request (None = use daemon default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
    /// Dry-run mode: check if command would be auto-approved without executing.
    /// Returns decision without actually running the command.
    #[serde(default)]
    pub dry_run: bool,
    /// Ask the daemon to send a [`StatusFrame`] BEFORE the decision, saying which
    /// path the request took (#1719). Defaults to false so an older client talking
    /// to a newer daemon sees the wire format it expects, unchanged.
    #[serde(default)]
    pub wants_status: bool,
    /// Run the command as this user instead of root (`sudo -u`, #2799). None means root.
    /// The client must send it with [`RequestMode::ExecAs`]; see that variant for why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
}

fn default_mode() -> RequestMode {
    RequestMode::Pam
}

/// A chunk of output streamed back from the daemon during exec mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutput {
    /// "stdout", "stderr", or "exit"
    pub stream: String,
    /// The data (for stdout/stderr) or empty (for exit)
    pub data: String,
    /// Exit code, only set when stream == "exit"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

/// Internal request record stored in the database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SudoRequestRecord {
    pub id: String,
    pub user: String,
    pub command: String,
    pub cwd: String,
    pub pid: u32,
    pub timestamp: DateTime<Utc>,
    pub status: Decision,
    pub timeout_seconds: u32,
    pub nonce: String,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<String>,
    pub reason: Option<String>,
    /// Base64-encoded stdin data (carried through for notification preview, not stored in DB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
    /// Size of decoded stdin in bytes (logged to audit DB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_bytes: Option<usize>,
    /// The user the command runs as (#2799). None means root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
}

impl SudoRequestRecord {
    pub fn new(req: SudoRequest, timeout_seconds: u32) -> Self {
        // Estimate decoded stdin size from base64 length (3 bytes per 4 chars)
        let stdin_bytes = req.stdin.as_ref().map(|s| s.len() * 3 / 4);
        Self {
            id: Uuid::new_v4().to_string(),
            user: req.user,
            command: req.command,
            cwd: req.cwd,
            pid: req.pid,
            timestamp: Utc::now(),
            status: Decision::Pending,
            timeout_seconds,
            nonce: Uuid::new_v4().to_string(),
            decided_at: None,
            decided_by: None,
            reason: req.reason,
            stdin: req.stdin,
            stdin_bytes,
            run_as: req.run_as,
        }
    }
}

/// Response sent from the daemon back to the PAM module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SudoResponse {
    pub request_id: String,
    pub decision: Decision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request for temporary allowlist rules sent from the CLI to the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TempRuleRequest {
    pub user: String,
    pub patterns: Vec<String>,
    pub duration_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response to a temporary rule request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TempRuleResponse {
    pub request_id: String,
    pub decision: Decision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Request to list all active rules for a user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListRulesRequest {
    pub user: String,
}

/// Request daemon status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusRequest {
    pub user: String,
}

/// Response with daemon status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResponse {
    /// Daemon uptime in seconds.
    pub uptime_seconds: u64,
    /// Number of pending approval requests.
    pub pending_requests: u32,
    /// Total requests in the last hour.
    pub requests_last_hour: u32,
    /// Approval rate in the last hour (0.0 - 1.0).
    pub approval_rate: f64,
    /// Whether Bitwarden integration is active.
    pub bw_active: bool,
}

/// Request command history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryRequest {
    pub user: String,
    /// Maximum number of entries to return.
    #[serde(default = "default_history_limit")]
    pub limit: u32,
}

fn default_history_limit() -> u32 {
    20
}

/// A single history entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub command: String,
    pub timestamp: String,
    pub status: String,
    pub decided_by: Option<String>,
    /// The user the command ran as (#2799). None means root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
}

/// Response with command history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryResponse {
    pub entries: Vec<HistoryEntry>,
}

/// An active temporary rule with its patterns and expiry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveTempRule {
    /// The rule's id, which `--revoke-rule` takes (#3270). Empty from a daemon that
    /// predates revoke.
    #[serde(default)]
    pub id: String,
    pub patterns: Vec<String>,
    pub expires_at: String,
}

/// Request to end active temp rules early (#3270). No approval is asked: revoking only
/// removes privilege. The daemon acts only on rules of the connecting user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeTempRuleRequest {
    pub user: String,
    /// A rule id, a unique prefix of one, or `all` for every active temp rule of the user.
    pub id: String,
}

/// Response to a [`RevokeTempRuleRequest`]: the rules that it ended.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeTempRuleResponse {
    pub revoked: Vec<ActiveTempRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response containing all active rules for a user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListRulesResponse {
    pub allowlist: Vec<String>,
    pub temp_rules: Vec<ActiveTempRule>,
    pub nopasswd_rules: Vec<String>,
    /// Rules that auto-approve a command as a named user, keyed by that user (#2799).
    #[serde(default)]
    pub allowlist_run_as: std::collections::BTreeMap<String, Vec<String>>,
}

/// Request to retrieve a Bitwarden vault item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BwGetRequest {
    pub user: String,
    pub item_name: String,
    /// Which field to retrieve: "password", "username", "totp", "notes", "uri"
    #[serde(default = "default_bw_field")]
    pub field: String,
}

fn default_bw_field() -> String {
    "password".to_string()
}

/// Response to a Bitwarden get request.
/// Phase 1: decision set, value: None, awaiting_confirmation: true
/// Phase 2: value set (credential), awaiting_confirmation: false
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BwGetResponse {
    pub request_id: String,
    pub decision: Decision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_item_name: Option<String>,
    #[serde(default)]
    pub awaiting_confirmation: bool,
}

/// Request to lock the Bitwarden vault session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BwLockRequest {
    pub user: String,
}

/// Response to a lock request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BwLockResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request to check vault session status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BwStatusRequest {
    pub user: String,
}

/// Response with vault status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BwStatusResponse {
    pub session_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used: Option<String>,
}

/// Wire-level message wrapper for the Unix socket protocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SocketMessage {
    SudoRequest(SudoRequest),
    TempRuleRequest(TempRuleRequest),
    ListRules(ListRulesRequest),
    Status(StatusRequest),
    History(HistoryRequest),
    BwGet(BwGetRequest),
    BwLock(BwLockRequest),
    BwStatus(BwStatusRequest),
    RevokeTempRule(RevokeTempRuleRequest),
}

/// Which path a sudo request took, sent BEFORE the decision when the client set
/// [`SudoRequest::wants_status`] (#1719).
///
/// The client previously had no way to know whether a human was involved: the daemon
/// sent a single frame, the decision, and by the time it arrived any wait was already
/// over. So the CLI warned "a human must tap approve/deny" on EVERY command, including
/// the ones the allowlist approves in milliseconds — which trains the reader to ignore
/// the warning exactly when it is true.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    /// Approved by the daemon itself (allowlist, temp rule, or NOPASSWD). No human.
    AutoApproved,
    /// Refused by the daemon itself (denylist, validation, rate limit). No human.
    AutoDenied,
    /// Escalated: a notification has gone out and the daemon is now waiting on a person.
    WaitingForHuman,
}

/// The interim frame carrying a [`RequestStatus`]. Its `status` field is what
/// distinguishes it from a [`SudoResponse`] on the wire, so a client can tell the two
/// apart by attempting to parse and falling back — no version negotiation needed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct StatusFrame {
    pub status: RequestStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Pending,
    Approved,
    Denied,
    Timeout,
    /// Command matches a sudo NOPASSWD rule — CLI should exec via sudo directly.
    UseSudo,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Pending => "pending",
            Decision::Approved => "approved",
            Decision::Denied => "denied",
            Decision::Timeout => "timeout",
            Decision::UseSudo => "use_sudo",
        }
    }

    // Deliberately inherent, not std::str::FromStr: callers want a plain Option/Result here
    // without importing the trait, and the name matches the rest of this module.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Decision::Pending),
            "approved" => Some(Decision::Approved),
            "denied" => Some(Decision::Denied),
            "timeout" => Some(Decision::Timeout),
            "use_sudo" => Some(Decision::UseSudo),
            _ => None,
        }
    }
}

/// Default socket path for daemon communication.
pub const DEFAULT_SOCKET_PATH: &str = "/var/run/aisudo/aisudo.sock";

/// Default timeout in seconds.
pub const DEFAULT_TIMEOUT_SECONDS: u32 = 60;

#[cfg(test)]
mod tests {
    use super::*;

    /// A daemon that predates run_as must refuse a -u request, not run it as root (#2799).
    #[test]
    fn a_daemon_that_predates_run_as_cannot_parse_a_run_as_request() {
        // RequestMode as it stood before #2799.
        #[derive(Deserialize)]
        #[serde(rename_all = "lowercase")]
        #[allow(dead_code)]
        enum OldMode {
            Pam,
            Exec,
        }
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct OldRequest {
            mode: OldMode,
        }
        let mut req = SudoRequest {
            user: "alice".to_string(),
            command: "id".to_string(),
            cwd: "/".to_string(),
            pid: 1,
            mode: RequestMode::ExecAs,
            reason: None,
            stdin: None,
            skip_nopasswd: false,
            timeout_seconds: None,
            dry_run: false,
            wants_status: true,
            run_as: Some("rich".to_string()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(serde_json::from_str::<OldRequest>(&json).is_err(), "{json}");

        // Control: the plain modes still parse, so the check above can tell them apart.
        req.mode = RequestMode::Exec;
        let json = serde_json::to_string(&req).unwrap();
        assert!(serde_json::from_str::<OldRequest>(&json).is_ok(), "{json}");
    }

    /// Without -u the bytes on the wire do not change.
    #[test]
    fn a_root_request_serializes_without_any_run_as_field() {
        let req = SudoRequest {
            user: "alice".to_string(),
            command: "id".to_string(),
            cwd: "/".to_string(),
            pid: 1,
            mode: RequestMode::Exec,
            reason: None,
            stdin: None,
            skip_nopasswd: false,
            timeout_seconds: None,
            dry_run: false,
            wants_status: true,
            run_as: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(!json.contains("run_as"), "{json}");
        assert!(json.contains(r#""mode":"exec""#), "{json}");
    }

    #[test]
    fn decision_as_str_all_variants() {
        assert_eq!(Decision::Pending.as_str(), "pending");
        assert_eq!(Decision::Approved.as_str(), "approved");
        assert_eq!(Decision::Denied.as_str(), "denied");
        assert_eq!(Decision::Timeout.as_str(), "timeout");
        assert_eq!(Decision::UseSudo.as_str(), "use_sudo");
    }

    #[test]
    fn decision_from_str_all_variants() {
        assert_eq!(Decision::from_str("pending"), Some(Decision::Pending));
        assert_eq!(Decision::from_str("approved"), Some(Decision::Approved));
        assert_eq!(Decision::from_str("denied"), Some(Decision::Denied));
        assert_eq!(Decision::from_str("timeout"), Some(Decision::Timeout));
        assert_eq!(Decision::from_str("use_sudo"), Some(Decision::UseSudo));
        assert_eq!(Decision::from_str("unknown"), None);
        assert_eq!(Decision::from_str(""), None);
    }

    #[test]
    fn sudo_request_record_new_with_stdin() {
        let req = SudoRequest {
            user: "alice".to_string(),
            command: "ls -la".to_string(),
            cwd: "/home/alice".to_string(),
            pid: 1234,
            mode: RequestMode::Exec,
            reason: Some("testing".to_string()),
            stdin: Some("aGVsbG8=".to_string()),
            skip_nopasswd: false,
            timeout_seconds: None,
            dry_run: false,
            wants_status: false,
            run_as: None,
        };
        let record = SudoRequestRecord::new(req, 60);
        assert_eq!(record.user, "alice");
        assert_eq!(record.command, "ls -la");
        assert_eq!(record.cwd, "/home/alice");
        assert_eq!(record.pid, 1234);
        assert_eq!(record.status, Decision::Pending);
        assert_eq!(record.timeout_seconds, 60);
        assert_eq!(record.reason.as_deref(), Some("testing"));
        assert!(record.stdin.is_some());
        assert_eq!(record.stdin_bytes, Some(6));
        assert!(!record.id.is_empty());
        assert!(!record.nonce.is_empty());
    }

    #[test]
    fn sudo_request_record_new_without_stdin() {
        let req = SudoRequest {
            user: "bob".to_string(),
            command: "whoami".to_string(),
            cwd: "/".to_string(),
            pid: 42,
            mode: RequestMode::Pam,
            reason: None,
            stdin: None,
            skip_nopasswd: false,
            timeout_seconds: None,
            dry_run: false,
            wants_status: false,
            run_as: None,
        };
        let record = SudoRequestRecord::new(req, 30);
        assert_eq!(record.user, "bob");
        assert!(record.stdin.is_none());
        assert!(record.stdin_bytes.is_none());
        assert!(record.decided_at.is_none());
        assert!(record.decided_by.is_none());
    }

    #[test]
    fn default_mode_is_pam() {
        let json = r#"{"user":"a","command":"b","cwd":"/","pid":1}"#;
        let req: SudoRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.mode, RequestMode::Pam);
    }

    #[test]
    fn socket_message_sudo_request_roundtrip() {
        let msg = SocketMessage::SudoRequest(SudoRequest {
            user: "test".to_string(),
            command: "ls".to_string(),
            cwd: "/".to_string(),
            pid: 1,
            mode: RequestMode::Exec,
            reason: None,
            stdin: None,
            skip_nopasswd: false,
            timeout_seconds: None,
            dry_run: false,
            wants_status: false,
            run_as: None,
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"sudo_request\""));
        let _: SocketMessage = serde_json::from_str(&json).unwrap();
    }

    #[test]
    fn socket_message_temp_rule_request_roundtrip() {
        let msg = SocketMessage::TempRuleRequest(TempRuleRequest {
            user: "test".to_string(),
            patterns: vec!["apt install".to_string()],
            duration_seconds: 3600,
            reason: Some("need deps".to_string()),
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"temp_rule_request\""));
        let _: SocketMessage = serde_json::from_str(&json).unwrap();
    }

    #[test]
    fn socket_message_list_rules_roundtrip() {
        let msg = SocketMessage::ListRules(ListRulesRequest {
            user: "test".to_string(),
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"list_rules\""));
        let _: SocketMessage = serde_json::from_str(&json).unwrap();
    }

    #[test]
    fn socket_message_revoke_temp_rule_roundtrip() {
        let msg = SocketMessage::RevokeTempRule(RevokeTempRuleRequest {
            user: "test".to_string(),
            id: "all".to_string(),
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"revoke_temp_rule\""), "{json}");
        let _: SocketMessage = serde_json::from_str(&json).unwrap();
    }

    #[test]
    fn an_active_temp_rule_from_a_daemon_without_ids_still_parses() {
        let r: ActiveTempRule =
            serde_json::from_str(r#"{"patterns":["ls"],"expires_at":"x"}"#).unwrap();
        assert_eq!(r.id, "");
    }

    #[test]
    fn sudo_response_serde() {
        let resp = SudoResponse {
            request_id: "abc".to_string(),
            decision: Decision::Approved,
            error: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let deserialized: SudoResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.decision, Decision::Approved);
        assert!(deserialized.error.is_none());
    }

    #[test]
    fn sudo_response_with_error() {
        let resp = SudoResponse {
            request_id: "abc".to_string(),
            decision: Decision::Denied,
            error: Some("rate limit exceeded".to_string()),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let deserialized: SudoResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.error.as_deref(), Some("rate limit exceeded"));
    }

    #[test]
    fn exec_output_serde() {
        let output = ExecOutput {
            stream: "stdout".to_string(),
            data: "hello".to_string(),
            exit_code: None,
        };
        let json = serde_json::to_string(&output).unwrap();
        assert!(!json.contains("exit_code"));

        let output_exit = ExecOutput {
            stream: "exit".to_string(),
            data: String::new(),
            exit_code: Some(0),
        };
        let json = serde_json::to_string(&output_exit).unwrap();
        assert!(json.contains("\"exit_code\":0"));
    }

    #[test]
    fn temp_rule_response_serde() {
        let resp = TempRuleResponse {
            request_id: "r1".to_string(),
            decision: Decision::Approved,
            error: None,
            expires_at: Some("2025-01-01T00:00:00Z".to_string()),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let deserialized: TempRuleResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(
            deserialized.expires_at.as_deref(),
            Some("2025-01-01T00:00:00Z")
        );
    }

    #[test]
    fn socket_message_bw_get_roundtrip() {
        let msg = SocketMessage::BwGet(BwGetRequest {
            user: "test".to_string(),
            item_name: "GitHub Token".to_string(),
            field: "password".to_string(),
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"bw_get\""));
        let _: SocketMessage = serde_json::from_str(&json).unwrap();
    }

    #[test]
    fn socket_message_bw_lock_roundtrip() {
        let msg = SocketMessage::BwLock(BwLockRequest {
            user: "test".to_string(),
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"bw_lock\""));
        let _: SocketMessage = serde_json::from_str(&json).unwrap();
    }

    #[test]
    fn socket_message_bw_status_roundtrip() {
        let msg = SocketMessage::BwStatus(BwStatusRequest {
            user: "test".to_string(),
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"bw_status\""));
        let _: SocketMessage = serde_json::from_str(&json).unwrap();
    }

    #[test]
    fn bw_get_request_default_field() {
        let json = r#"{"user":"a","item_name":"test"}"#;
        let req: BwGetRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.field, "password");
    }

    #[test]
    fn bw_get_response_serde() {
        let resp = BwGetResponse {
            request_id: "abc".to_string(),
            decision: Decision::Approved,
            value: Some("secret123".to_string()),
            error: None,
            resolved_item_name: Some("GitHub Token".to_string()),
            awaiting_confirmation: false,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let deserialized: BwGetResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.decision, Decision::Approved);
        assert_eq!(deserialized.value.as_deref(), Some("secret123"));
        assert!(!deserialized.awaiting_confirmation);
    }

    #[test]
    fn bw_get_response_phase1() {
        let resp = BwGetResponse {
            request_id: "abc".to_string(),
            decision: Decision::Approved,
            value: None,
            error: None,
            resolved_item_name: Some("GitHub Token".to_string()),
            awaiting_confirmation: true,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains("\"value\""));
        let deserialized: BwGetResponse = serde_json::from_str(&json).unwrap();
        assert!(deserialized.value.is_none());
        assert!(deserialized.awaiting_confirmation);
    }

    #[test]
    fn bw_lock_response_serde() {
        let resp = BwLockResponse {
            success: true,
            error: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let deserialized: BwLockResponse = serde_json::from_str(&json).unwrap();
        assert!(deserialized.success);
        assert!(deserialized.error.is_none());
    }

    #[test]
    fn bw_status_response_serde() {
        let resp = BwStatusResponse {
            session_active: true,
            locked_since: None,
            last_used: Some("2026-02-08T12:00:00Z".to_string()),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let deserialized: BwStatusResponse = serde_json::from_str(&json).unwrap();
        assert!(deserialized.session_active);
        assert!(deserialized.locked_since.is_none());
        assert_eq!(
            deserialized.last_used.as_deref(),
            Some("2026-02-08T12:00:00Z")
        );
    }

    #[test]
    fn list_rules_response_serde() {
        let resp = ListRulesResponse {
            allowlist_run_as: Default::default(),
            allowlist: vec!["apt list".to_string()],
            temp_rules: vec![ActiveTempRule {
                id: "r1".to_string(),
                patterns: vec!["docker ps".to_string()],
                expires_at: "2025-01-01T00:00:00Z".to_string(),
            }],
            nopasswd_rules: vec!["/usr/bin/apt".to_string()],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let deserialized: ListRulesResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.allowlist.len(), 1);
        assert_eq!(deserialized.temp_rules.len(), 1);
        assert_eq!(deserialized.nopasswd_rules.len(), 1);
    }
}

#[cfg(test)]
mod status_frame_tests {
    use super::*;

    /// The whole compatibility story rests on the two frames being distinguishable by a
    /// parse attempt, with no version negotiation: a client that asked for a status frame
    /// but is talking to an OLDER daemon receives the decision immediately, and must not
    /// mistake it for a status.
    #[test]
    fn a_decision_does_not_parse_as_a_status_frame() {
        let decision = r#"{"request_id":"abc","decision":"approved"}"#;
        assert!(serde_json::from_str::<StatusFrame>(decision).is_err());
        assert!(serde_json::from_str::<SudoResponse>(decision).is_ok());
    }

    #[test]
    fn a_status_frame_does_not_parse_as_a_decision() {
        let status = r#"{"status":"waiting_for_human"}"#;
        assert!(serde_json::from_str::<SudoResponse>(status).is_err());
        assert_eq!(
            serde_json::from_str::<StatusFrame>(status).unwrap().status,
            RequestStatus::WaitingForHuman
        );
    }

    #[test]
    fn every_status_round_trips_on_the_wire() {
        for s in [
            RequestStatus::AutoApproved,
            RequestStatus::AutoDenied,
            RequestStatus::WaitingForHuman,
        ] {
            let json = serde_json::to_string(&StatusFrame { status: s }).unwrap();
            assert_eq!(
                serde_json::from_str::<StatusFrame>(&json).unwrap().status,
                s
            );
        }
    }

    /// An older CLI does not send the field at all. It must deserialise as false, so the
    /// daemon stays silent for it and the old one-frame wire format is preserved.
    #[test]
    fn a_request_without_wants_status_defaults_to_false() {
        let old = r#"{"user":"u","command":"echo hi","cwd":"/","pid":1}"#;
        let req: SudoRequest = serde_json::from_str(old).unwrap();
        assert!(!req.wants_status);
    }
}
