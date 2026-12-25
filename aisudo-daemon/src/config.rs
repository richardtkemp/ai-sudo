use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use toml::Value;

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default = "default_socket_path")]
    pub socket_path: PathBuf,

    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,

    #[serde(default = "default_timeout")]
    pub timeout_seconds: u32,

    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Commands that are always denied, regardless of allowlist or temp rules.
    /// Checked before allowlist - deny takes precedence.
    /// Pattern matching is prefix-based, same as allowlist.
    #[serde(default)]
    pub denylist: Vec<String>,

    /// Per-user allowlists. Keys are usernames, values are lists of command patterns.
    /// These are additive to the global allowlist.
    #[serde(default)]
    pub allowlist_per_user: std::collections::HashMap<String, Vec<String>>,

    /// Argument policies for allowlist entries, keyed by the entry's exact
    /// pattern string (e.g. `[allowlist_args."apt install"]`). An entry with a
    /// policy auto-approves only when EVERY argument after the pattern passes
    /// it; otherwise the command goes to a human, it is not denied (#2699).
    /// Applies to the global, the per-user and the run-as allowlists. Temp rules are not
    /// affected.
    #[serde(default)]
    pub allowlist_args: AllowlistArgs,

    /// Allowlist pattern -> shell-special or whitespace characters that its
    /// operands may also contain (#3537). `Config::load` copies each value into
    /// `ArgRule::extra_chars`; an entry without a policy is not affected.
    ///
    /// A top-level table, not an `ArgRule` key: a daemon that predates it ignores
    /// the table and asks for a tap, where an unknown `ArgRule` key would make it
    /// reject the whole config.
    #[serde(default)]
    pub allowlist_args_extra_chars: std::collections::HashMap<String, String>,

    /// Commands that auto-approve when run as a named user (`sudo -u <user>`, #2799).
    /// Keys are target users, values are command patterns (same matching as `allowlist`).
    ///
    /// This is the only rule that auto-approves `-u`. `allowlist`, `allowlist_per_user`,
    /// temp rules and sudoers NOPASSWD all mean "as root" and never match a `-u` request,
    /// and an entry here never matches a request to run as root or as another user.
    /// Not to be confused with `allowlist_per_user`, whose keys are the REQUESTING user.
    #[serde(default)]
    pub allowlist_run_as: std::collections::HashMap<String, Vec<String>>,

    pub telegram: Option<TelegramConfig>,

    pub askgw: Option<AskgwConfig>,

    pub askgw_http: Option<AskgwHttpConfig>,

    #[serde(default = "default_limits")]
    pub limits: LimitsConfig,

    #[serde(default)]
    pub hot_reload: bool,

    pub bitwarden: Option<BitwardenConfig>,
}

/// Argument policy for one allowlist entry (#2699). Fail-closed: an argument
/// that is not an exact listed flag and not a permitted operand needs a tap.
/// Arguments are judged as the command receives them, after quotes are removed.
///
/// A prefix denylist of bad flags cannot do this job: apt accepts grouped
/// short options (`-qoDPkg::Pre-Invoke::=cmd`), so `-o` hides inside a token
/// that does not start with `-o`. Listing what IS allowed closes every
/// spelling at once.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgRule {
    /// Exact argument tokens that are allowed, e.g. `"-y"`, `"--no-install-recommends"`.
    /// Any other token starting with `-` needs a tap.
    #[serde(default)]
    pub flags: Vec<String>,

    /// Characters an operand (a token not starting with `-`) may contain.
    /// `a-z` style ranges are allowed; a `-` at either end is literal.
    /// Absent means no operands are allowed. Shell-special characters (quotes,
    /// `$`, `\`, globs, braces, `~`, whitespace...) do not pass even if listed
    /// here; see `Config::allowlist_args_extra_chars`.
    #[serde(default)]
    pub operand_chars: Option<String>,

    /// An operand starting with one of these needs a tap. For `apt install`,
    /// `"."` stops `.` and `..` (a source directory, i.e. a path).
    #[serde(default)]
    pub operand_deny_prefixes: Vec<String>,

    /// An operand ending in one of these needs a tap. For `apt install`,
    /// `"-"` stops `pkg-` (apt's "remove pkg" syntax) and `".deb"` a local
    /// package file.
    #[serde(default)]
    pub operand_deny_suffixes: Vec<String>,

    /// Filled from `Config::allowlist_args_extra_chars`, never read from the policy.
    #[serde(skip)]
    pub extra_chars: String,
}

/// Allowlist pattern -> its argument policy.
pub type AllowlistArgs = std::collections::HashMap<String, ArgRule>;

#[derive(Debug, Deserialize)]
pub struct TelegramConfig {
    pub bot_token: String,
    pub chat_id: i64,

    #[serde(default = "default_poll_timeout")]
    pub poll_timeout_seconds: u32,

    /// Custom Telegram message template for sudo approval requests.
    /// Supports {{user}}, {{command}}, {{directory}}, {{hostname}}, {{timestamp}},
    /// {{reason}}, {{pid}}, {{request_id}}, {{timeout}}, {{stdin}} variables.
    /// Must include at least {{user}} and {{command}}.
    #[serde(default)]
    pub message_template: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AskgwConfig {
    /// Path to the askgw Unix socket (typically foci's data dir / askgw.sock).
    pub socket_path: PathBuf,

    /// Expected owner of the socket file — either a username ("foci") or a
    /// numeric uid ("994"). Before connecting, the backend stats the socket
    /// and refuses to proceed if the owner doesn't match. Protocol §3.2.
    pub gateway_uid: String,

    /// Optional agent name to route asks to (e.g. "clutch"). If unset, the
    /// gateway uses its default routing.
    #[serde(default)]
    pub agent: Option<String>,
}

/// Configuration for the HTTP askgw backend — reaches foci's ask-gateway over
/// the network (its HTTP askgw endpoint, foci-side todo #1463) instead of a
/// Unix socket. For a REMOTE host (e.g. a Mac) that can't reach the local
/// socket without ssh-forwarding it. See notification::askgw_http for the
/// wire contract (ASSUMED — reconcile against foci #1463 at review) and
/// notes-1464.md for the exact request/response JSON this was built against.
#[derive(Debug, Deserialize)]
pub struct AskgwHttpConfig {
    /// Base URL of foci's HTTP server, e.g. "https://foci.example.ts.net".
    /// No trailing slash. The backend appends /askgw/ask, /askgw/ask/{id},
    /// and /askgw/ask/{id}/cancel. The PRIMARY endpoint when
    /// `fallback_endpoint` is set.
    pub endpoint: String,

    /// Optional second base URL, tried when `endpoint` cannot be reached
    /// (e.g. `endpoint` = foci's LAN address, this = its Tailscale address,
    /// so approvals still work off the home LAN). See notification::askgw_http
    /// "Primary + fallback endpoint" for exactly when a request moves here.
    #[serde(default)]
    pub fallback_endpoint: Option<String>,

    /// Bearer token — the SAME value as foci's `http.api_key` secret. Sent as
    /// `Authorization: Bearer <api_key>` on every request, mirroring foci's
    /// existing HTTP auth (cmd/foci-gw/http.go authMiddleware).
    pub api_key: String,

    /// Optional agent name to route asks to (e.g. "clutch"). If unset, the
    /// gateway uses its default routing. Same semantics as [askgw].agent.
    #[serde(default)]
    pub agent: Option<String>,

    /// How long each long-poll GET is allowed to block server-side, in
    /// seconds, before returning a "pending" status for the client to
    /// re-poll. foci's endpoint is assumed to clamp this to its own
    /// server-side max regardless of what's requested here.
    #[serde(default = "default_askgw_http_poll_wait")]
    pub poll_wait_seconds: u32,

    /// HTTP client timeout for each individual request (submit/poll/cancel),
    /// in seconds. Must exceed poll_wait_seconds by a margin so the long-poll
    /// response itself isn't cut off by the client's own request timeout.
    #[serde(default = "default_askgw_http_request_timeout")]
    pub request_timeout_seconds: u32,

    /// TCP/TLS connect timeout per request, in seconds. Bounds how long an
    /// unreachable endpoint (e.g. a LAN address blackholed on a foreign
    /// network) delays the move to `fallback_endpoint`.
    #[serde(default = "default_askgw_http_connect_timeout")]
    pub connect_timeout_seconds: u32,
}

impl AskgwHttpConfig {
    /// Base URLs in preference order: `endpoint`, then `fallback_endpoint`.
    pub fn endpoints(&self) -> Vec<String> {
        std::iter::once(self.endpoint.clone())
            .chain(self.fallback_endpoint.clone())
            .collect()
    }
}

fn default_askgw_http_poll_wait() -> u32 {
    20
}

fn default_askgw_http_request_timeout() -> u32 {
    30
}

fn default_askgw_http_connect_timeout() -> u32 {
    5
}

fn default_socket_path() -> PathBuf {
    PathBuf::from("/var/run/aisudo/aisudo.sock")
}

#[cfg(target_os = "macos")]
fn default_db_path() -> PathBuf {
    // /var/lib does not exist by default on Darwin; /var/db is the macOS
    // convention (used by dyld, locationd, etc.).
    PathBuf::from("/var/db/aisudo/aisudo.db")
}

#[cfg(not(target_os = "macos"))]
fn default_db_path() -> PathBuf {
    PathBuf::from("/var/lib/aisudo/aisudo.db")
}

fn default_timeout() -> u32 {
    60
}

fn default_poll_timeout() -> u32 {
    30
}

/// Rate limiting mode: per-user or global.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum RateLimitMode {
    /// Each user has their own rate limit bucket.
    #[default]
    PerUser,
    /// All users share a single global rate limit bucket.
    Global,
}

/// Binary ownership check level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum BinaryOwnershipCheck {
    /// No ownership checking.
    Off,
    /// Check only auto-approved commands (allowlist/temp rules).
    #[default]
    Auto,
    /// Check all commands, including human-approved (Telegram) ones.
    All,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LimitsConfig {
    #[serde(default = "default_max_stdin")]
    pub max_stdin_bytes: usize,

    #[serde(default = "default_stdin_preview")]
    pub stdin_preview_bytes: usize,

    #[serde(default = "default_max_temp_rule_duration")]
    pub max_temp_rule_duration_seconds: u32,

    /// Maximum requests per rate limit window.
    /// Default: 30 (same as previous hardcoded value).
    #[serde(default = "default_rate_limit_requests")]
    pub rate_limit_requests: u32,

    /// Rate limit window duration in seconds.
    /// Default: 60 (1 minute).
    #[serde(default = "default_rate_limit_window_seconds")]
    pub rate_limit_window_seconds: u32,

    /// Whether auto-approved commands count toward the rate limit.
    ///
    /// "Auto-approved" means the daemon decided without asking a human: an allowlist
    /// match, an active temp rule, or a sudoers NOPASSWD match. Such a command is
    /// never BLOCKED by the limit either way — it is decided before the check runs.
    /// This flag controls whether it still CONSUMES the budget that later
    /// human-approval requests draw on.
    ///
    /// Default: false. The limit exists to protect the human's attention, and an
    /// auto-approved command notifies nobody, so a burst of them must not push a
    /// genuine approval request over the edge. Set true to make the limit a brake on
    /// total privileged activity instead — a cap on a runaway loop running thousands
    /// of individually-allowlisted root commands.
    #[serde(default)]
    pub rate_limit_count_allowlisted: bool,

    /// Rate limit mode: per_user (default) or global.
    #[serde(default)]
    pub rate_limit_mode: RateLimitMode,

    /// Check binary ownership before execution.
    /// - "off": no ownership checking
    /// - "auto": check only auto-approved commands (allowlist/temp rules) [default]
    /// - "all": check all commands, including human-approved (Telegram) ones
    ///
    /// Also accepts true (= "auto") and false (= "off") for backward compatibility.
    #[serde(default, deserialize_with = "deserialize_binary_ownership_check")]
    pub check_binary_ownership: BinaryOwnershipCheck,

    /// Additional UIDs (beyond root) whose binaries are trusted for auto-execution.
    /// Default: empty (only root-owned binaries allowed).
    #[serde(default)]
    pub allowed_binary_owners: Vec<u32>,

    /// Strip shell wrappers (bash/sh -c '...') before allowlist matching.
    /// When true, commands like `bash -c 'systemctl restart foo'` are matched
    /// as `systemctl restart foo` against the allowlist. The original command
    /// (with shell wrapper) is still what gets executed.
    /// Default: false.
    #[serde(default)]
    pub strip_shell_prefix: bool,

    /// Delete audit/history records older than this many days (requests,
    /// audit_log, bw_requests, bw_session_events, temp_rules, completed scrubs).
    /// 0 disables pruning (keep forever). Default: 365.
    #[serde(default = "default_history_retention_days")]
    pub history_retention_days: u32,
}

fn default_rate_limit_requests() -> u32 {
    30
}

fn default_history_retention_days() -> u32 {
    365
}

fn default_rate_limit_window_seconds() -> u32 {
    60
}

/// Deserialize `check_binary_ownership` from either a bool (backward compat) or a string enum.
fn deserialize_binary_ownership_check<'de, D>(
    deserializer: D,
) -> Result<BinaryOwnershipCheck, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de;

    struct BoolOrEnum;

    impl<'de> de::Visitor<'de> for BoolOrEnum {
        type Value = BinaryOwnershipCheck;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a boolean or one of: \"off\", \"auto\", \"all\"")
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(if v {
                BinaryOwnershipCheck::Auto
            } else {
                BinaryOwnershipCheck::Off
            })
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            match v {
                "off" | "false" => Ok(BinaryOwnershipCheck::Off),
                "auto" | "true" => Ok(BinaryOwnershipCheck::Auto),
                "all" => Ok(BinaryOwnershipCheck::All),
                _ => Err(de::Error::unknown_variant(v, &["off", "auto", "all"])),
            }
        }
    }

    deserializer.deserialize_any(BoolOrEnum)
}

fn default_max_stdin() -> usize {
    10 * 1024 * 1024 // 10 MB
}

fn default_stdin_preview() -> usize {
    2048
}

fn default_max_temp_rule_duration() -> u32 {
    86400 // 24 hours
}

fn default_limits() -> LimitsConfig {
    LimitsConfig {
        max_stdin_bytes: default_max_stdin(),
        stdin_preview_bytes: default_stdin_preview(),
        max_temp_rule_duration_seconds: default_max_temp_rule_duration(),
        rate_limit_requests: default_rate_limit_requests(),
        rate_limit_window_seconds: default_rate_limit_window_seconds(),
        rate_limit_count_allowlisted: false,
        rate_limit_mode: RateLimitMode::PerUser,
        check_binary_ownership: BinaryOwnershipCheck::Auto,
        allowed_binary_owners: Vec::new(),
        strip_shell_prefix: false,
        history_retention_days: default_history_retention_days(),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BitwardenConfig {
    #[serde(default = "default_bw_enabled")]
    pub enabled: bool,

    #[serde(default = "default_bw_binary")]
    pub bw_binary: PathBuf,

    /// Auto-lock timeout in seconds (idle before session is locked).
    #[serde(default = "default_auto_lock_timeout")]
    pub auto_lock_timeout: u32,

    /// Seconds after retrieval before scrubbing credential from logs.
    #[serde(default = "default_scrub_delay")]
    pub scrub_delay: u32,

    /// How often the scrubber checks for pending scrubs (seconds).
    #[serde(default = "default_scrub_interval")]
    pub scrub_interval: u32,

    /// Directory containing session log .jsonl files to scrub.
    pub session_log_dir: PathBuf,

    /// Web UI port (bound to localhost, exposed via Tailscale Serve).
    #[serde(default = "default_web_ui_port")]
    pub web_ui_port: u16,

    /// Max BW requests per minute per user.
    #[serde(default = "default_bw_max_rpm")]
    pub max_requests_per_minute: u32,

    /// Max password entry attempts per request.
    #[serde(default = "default_max_password_attempts")]
    pub max_password_attempts: u32,

    /// Public base URL of the web UI (e.g. "https://host.tailnet.ts.net"), used to
    /// build the tappable unlock links sent over Telegram. If unset, link delivery
    /// is disabled (a warning is logged) and the locked notification just points at
    /// the dashboard.
    #[serde(default)]
    pub web_external_url: Option<String>,

    /// Lifetime of a single-use web access code (seconds).
    #[serde(default = "default_code_ttl")]
    pub code_ttl_seconds: u32,

    /// Lifetime of a web session after a code is redeemed (seconds).
    #[serde(default = "default_session_ttl")]
    pub session_ttl_seconds: u32,

    /// Minimum interval between "send access code" requests, per caller identity (seconds).
    #[serde(default = "default_code_request_cooldown")]
    pub code_request_cooldown_seconds: u32,
}

fn default_bw_enabled() -> bool {
    true
}

fn default_bw_binary() -> PathBuf {
    PathBuf::from("/usr/bin/bw")
}

fn default_auto_lock_timeout() -> u32 {
    3600 // 1 hour
}

fn default_scrub_delay() -> u32 {
    600 // 10 minutes
}

fn default_scrub_interval() -> u32 {
    30
}

fn default_web_ui_port() -> u16 {
    8377
}

fn default_bw_max_rpm() -> u32 {
    10
}

fn default_max_password_attempts() -> u32 {
    5
}

fn default_code_ttl() -> u32 {
    600 // 10 minutes
}

fn default_session_ttl() -> u32 {
    900 // 15 minutes
}

fn default_code_request_cooldown() -> u32 {
    30
}

/// Recursively deep-merge two TOML values. Overlay wins for scalars.
/// For the `allowlist` key, arrays are appended and deduplicated.
fn merge_toml_values(base: Value, overlay: Value) -> Value {
    match (base, overlay) {
        (Value::Table(mut base_table), Value::Table(overlay_table)) => {
            for (key, overlay_val) in overlay_table {
                let merged = if let Some(base_val) = base_table.remove(&key) {
                    if key == "allowlist" {
                        merge_allowlist(base_val, overlay_val)
                    } else {
                        merge_toml_values(base_val, overlay_val)
                    }
                } else {
                    overlay_val
                };
                base_table.insert(key, merged);
            }
            Value::Table(base_table)
        }
        (_base, overlay) => overlay,
    }
}

/// Merge two allowlist arrays: concatenate and deduplicate, preserving order.
fn merge_allowlist(base: Value, overlay: Value) -> Value {
    match (base, overlay) {
        (Value::Array(mut base_arr), Value::Array(overlay_arr)) => {
            for item in overlay_arr {
                if !base_arr.contains(&item) {
                    base_arr.push(item);
                }
            }
            Value::Array(base_arr)
        }
        (_base, overlay) => overlay,
    }
}

/// Bare-defaults bootstrap content, installed at the config path if (and only
/// if) nothing exists there yet. This is `include_str!`-embedded from
/// `aisudo.toml.example` at the repo root so there is exactly one
/// hand-maintained copy of "what the defaults are and how conf.d/ works" -
/// the example a human copies for manual setup IS the file the daemon
/// installs on a fresh host. Every value in it is commented out - every field
/// the daemon reads is serde-defaulted, so a fully-commented file is valid
/// TOML that parses to the compiled-in defaults, including all three approval
/// backends ([askgw]/[askgw_http]/[telegram]) being unset. With none
/// configured, the daemon still starts (main.rs warns loudly, at startup and
/// on every request that would need approval) but denies any such request -
/// only allowlisted commands auto-approve until an operator enables a
/// backend, here or via a conf.d/ drop-in. See `ensure_default_config` below.
const DEFAULT_CONFIG: &str = include_str!("../../aisudo.toml.example");

/// If no file exists at `path`, write the bare-defaults bootstrap content
/// there and return. NEVER overwrites or merges an existing file - an
/// existing config is the operator's, full stop. Uses O_CREAT|O_EXCL
/// (`create_new`) so the "only if absent" check is atomic even against a
/// concurrent writer, rather than a separate `exists()` check + `write()`
/// that could race.
///
/// This closes the fresh-host bootstrap gap: a config-management tool (e.g.
/// dotfiles-ansible's aisudo role) may deliberately not reseed a base
/// aisudo.toml - doing so would freeze whatever the compiled-in defaults
/// happened to be at reseed time as though they'd been deliberately chosen,
/// defeating the point of pushing real settings into conf.d/*.toml drop-ins
/// instead. But *something* has to put a base file in place the first time,
/// and the daemon binary itself is the one thing guaranteed to run on every
/// provisioning path (a full `setup.sh` install, a bare `cp` of a rebuilt
/// binary onto an already-provisioned host, etc.) - so it's the natural
/// place to close the gap without coordinating a change across repos.
fn ensure_default_config(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| {
                anyhow::anyhow!(
                    "cannot create config directory '{}': {}",
                    parent.display(),
                    e
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Explicit 0755: don't inherit a tight process umask (e.g. the
                // daemon's systemd unit sets UMask=0117) onto a directory that
                // needs to stay traversable.
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).map_err(
                    |e| {
                        anyhow::anyhow!(
                            "cannot set permissions on config directory '{}': {}",
                            parent.display(),
                            e
                        )
                    },
                )?;
            }
        }
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // 0600: this file can carry a real backend's credentials if an
        // operator later edits it directly instead of using conf.d/.
        open_opts.mode(0o600);
    }

    match open_opts.open(path) {
        Ok(mut f) => {
            use std::io::Write;
            f.write_all(DEFAULT_CONFIG.as_bytes()).map_err(|e| {
                anyhow::anyhow!("cannot write default config '{}': {}", path.display(), e)
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "cannot set permissions on default config '{}': {}",
                            path.display(),
                            e
                        )
                    })?;
            }
            tracing::info!(
                "no config file at {} - installed bare-defaults config (add settings via conf.d/*.toml, not this file)",
                path.display()
            );
            Ok(())
        }
        // Already exists - created concurrently, or genuinely present. Either
        // way: never overwrite, just proceed to load whatever is there.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(anyhow::anyhow!(
            "cannot create default config '{}': {}",
            path.display(),
            e
        )),
    }
}

/// Load all `*.toml` files from `conf.d/` next to the main config file.
/// Returns an empty vec if the directory does not exist.
fn load_conf_d(config_path: &Path) -> anyhow::Result<Vec<(String, Value)>> {
    let conf_d = config_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("conf.d");

    if !conf_d.exists() {
        return Ok(Vec::new());
    }

    let mut entries: Vec<_> = std::fs::read_dir(&conf_d)
        .map_err(|e| anyhow::anyhow!("cannot read conf.d directory '{}': {}", conf_d.display(), e))?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let path = entry.path();
            // Skip non-files, hidden files, and non-.toml files
            if !path.is_file() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !name.ends_with(".toml") {
                return None;
            }
            Some((name, path))
        })
        .collect();

    // Sort alphabetically by filename for deterministic ordering
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut results = Vec::new();
    for (name, path) in entries {
        let content = std::fs::read_to_string(&path).map_err(|e| {
            anyhow::anyhow!("cannot read drop-in config '{}': {}", path.display(), e)
        })?;
        let value: Value = content
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid TOML in drop-in '{}': {}", name, e))?;
        results.push((name, value));
    }

    Ok(results)
}

impl Config {
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let config_path = Path::new(path);

        let content = std::fs::read_to_string(config_path)
            .map_err(|e| anyhow::anyhow!("cannot read config file '{}': {}", path, e))?;
        let mut base: Value = content
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid config in '{}': {}", path, e))?;

        let dropins = load_conf_d(config_path)?;
        for (name, overlay) in &dropins {
            tracing::info!("loaded drop-in config: conf.d/{}", name);
            base = merge_toml_values(base, overlay.clone());
        }

        let mut config: Config = base
            .try_into()
            .map_err(|e| anyhow::anyhow!("invalid config after merging drop-ins: {}", e))?;
        for (pattern, chars) in &config.allowlist_args_extra_chars {
            if let Some(rule) = config.allowlist_args.get_mut(pattern) {
                rule.extra_chars.clone_from(chars);
            }
        }
        Ok(config)
    }
}

/// Collect modification times for the main config file and all conf.d/*.toml files.
/// Returns sorted (path, mtime) pairs for deterministic comparison.
fn collect_config_mtimes(config_path: &Path) -> Vec<(PathBuf, SystemTime)> {
    let mut mtimes = Vec::new();

    // Main config file
    if let Ok(meta) = std::fs::metadata(config_path) {
        if let Ok(mtime) = meta.modified() {
            mtimes.push((config_path.to_path_buf(), mtime));
        }
    }

    // conf.d/*.toml (same filtering as load_conf_d)
    let conf_d = config_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("conf.d");

    if let Ok(entries) = std::fs::read_dir(&conf_d) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !name.ends_with(".toml") {
                continue;
            }
            if let Ok(meta) = std::fs::metadata(&path) {
                if let Ok(mtime) = meta.modified() {
                    mtimes.push((path, mtime));
                }
            }
        }
    }

    mtimes.sort_by(|a, b| a.0.cmp(&b.0));
    mtimes
}

/// Holds the current config and supports optional hot-reload on mtime changes.
pub struct ConfigHolder {
    path: String,
    config: std::sync::RwLock<Arc<Config>>,
    mtimes: std::sync::RwLock<Vec<(PathBuf, SystemTime)>>,
}

impl ConfigHolder {
    pub fn new(path: &str) -> anyhow::Result<Self> {
        let config_path = Path::new(path);
        ensure_default_config(config_path)?;
        let config = Config::load(path)?;
        let mtimes = collect_config_mtimes(config_path);
        Ok(Self {
            path: path.to_string(),
            config: std::sync::RwLock::new(Arc::new(config)),
            mtimes: std::sync::RwLock::new(mtimes),
        })
    }

    pub fn config(&self) -> Arc<Config> {
        let current = self.config.read().unwrap().clone();
        if !current.hot_reload {
            return current;
        }

        let new_mtimes = collect_config_mtimes(Path::new(&self.path));
        let old_mtimes = self.mtimes.read().unwrap();
        if *old_mtimes == new_mtimes {
            return current;
        }
        drop(old_mtimes);

        match Config::load(&self.path) {
            Ok(new_config) => {
                let new_config = Arc::new(new_config);
                tracing::info!("Config hot-reloaded from {}", self.path);
                *self.mtimes.write().unwrap() = new_mtimes;
                let ret = new_config.clone();
                *self.config.write().unwrap() = new_config;
                ret
            }
            Err(e) => {
                tracing::warn!("Config hot-reload failed, keeping old config: {e:#}");
                // Update mtimes so we don't retry every call until file changes again
                *self.mtimes.write().unwrap() = new_mtimes;
                current
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    /// Write a main config and return its path string.
    fn write_main_config(dir: &Path, content: &str) -> String {
        let path = dir.join("aisudo.toml");
        fs::write(&path, content).unwrap();
        path.to_string_lossy().to_string()
    }

    const BASE_CONFIG: &str = r#"
socket_path = "/tmp/test.sock"
db_path = "/tmp/test.db"
timeout_seconds = 30
allowlist = ["apt list", "systemctl status"]

[telegram]
bot_token = "token123"
chat_id = 42

[limits]
max_stdin_bytes = 1024
"#;

    #[test]
    fn no_conf_d_directory() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.timeout_seconds, 30);
        assert_eq!(config.allowlist, vec!["apt list", "systemctl status"]);
    }

    #[test]
    fn empty_conf_d_directory() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir(tmp.path().join("conf.d")).unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.timeout_seconds, 30);
    }

    #[test]
    fn scalar_override_from_dropin() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(conf_d.join("override.toml"), "timeout_seconds = 120\n").unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.timeout_seconds, 120);
        // Other fields unchanged
        assert_eq!(config.allowlist, vec!["apt list", "systemctl status"]);
    }

    #[test]
    fn allowlist_merge_and_dedup() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(
            conf_d.join("allowlist.toml"),
            r#"allowlist = ["apt list", "docker ps", "ls -la"]"#,
        )
        .unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        // "apt list" appears in both but should only appear once
        assert_eq!(
            config.allowlist,
            vec!["apt list", "systemctl status", "docker ps", "ls -la"]
        );
    }

    #[test]
    fn allowlist_args_load_from_a_dropin() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(
            conf_d.join("apt.toml"),
            r#"
allowlist = ["apt install"]

[allowlist_args."apt install"]
flags = ["-y"]
operand_chars = "a-z0-9+.:=~-"
operand_deny_prefixes = ["."]
operand_deny_suffixes = ["-", ".deb"]
"#,
        )
        .unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        let rule = config.allowlist_args.get("apt install").unwrap();
        assert_eq!(rule.flags, vec!["-y"]);
        assert_eq!(rule.operand_chars.as_deref(), Some("a-z0-9+.:=~-"));
        assert_eq!(rule.operand_deny_prefixes, vec!["."]);
        assert_eq!(rule.operand_deny_suffixes, vec!["-", ".deb"]);
    }

    #[test]
    fn allowlist_args_extra_chars_come_only_from_their_own_table() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let policy = "[allowlist_args.\"tool a\"]\noperand_chars = \"a-z{}\"\n\
                      [allowlist_args.\"tool b\"]\noperand_chars = \"a-z\"\n";
        fs::write(conf_d.join("a.toml"), policy).unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.allowlist_args["tool a"].extra_chars, "");

        // Another drop-in may hold the table. An entry with no policy is ignored.
        fs::write(
            conf_d.join("b.toml"),
            "[allowlist_args_extra_chars]\n\"tool b\" = \"{}\"\n\"tool c\" = \"$\"\n",
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.allowlist_args["tool a"].extra_chars, "");
        assert_eq!(config.allowlist_args["tool b"].extra_chars, "{}");
        assert_eq!(config.allowlist_args.len(), 2);

        // Inside a policy the key is an error, as for any unknown key.
        fs::write(
            conf_d.join("a.toml"),
            "[allowlist_args.\"tool a\"]\nextra_chars = \"{}\"\n",
        )
        .unwrap();
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn allowlist_run_as_loads_from_a_dropin_and_defaults_to_empty() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = write_main_config(dir.path(), "");
        assert!(Config::load(&path).unwrap().allowlist_run_as.is_empty());

        let conf_d = dir.path().join("conf.d");
        std::fs::create_dir_all(&conf_d).unwrap();
        std::fs::write(
            conf_d.join("a.toml"),
            "[allowlist_run_as]\nrich = [\"some-tool list\"]\n",
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.allowlist_run_as["rich"], vec!["some-tool list"]);
        assert!(config.allowlist.is_empty(), "must not widen the root list");
    }

    #[test]
    fn allowlist_args_absent_is_empty() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert!(config.allowlist_args.is_empty());
    }

    #[test]
    fn allowlist_args_misspelt_key_is_an_error_not_a_silent_default() {
        // A typo must not quietly drop a restriction (e.g. the deny suffixes).
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(
            conf_d.join("apt.toml"),
            r#"
[allowlist_args."apt install"]
operand_deny_suffix = ["-"]
"#,
        )
        .unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let err = Config::load(&path).unwrap_err().to_string();
        assert!(err.contains("operand_deny_suffix"), "{err}");
    }

    #[test]
    fn nested_table_merge() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        // Only override chat_id within [telegram], leave bot_token intact
        fs::write(conf_d.join("telegram.toml"), "[telegram]\nchat_id = 999\n").unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        let tg = config.telegram.unwrap();
        assert_eq!(tg.chat_id, 999);
        assert_eq!(tg.bot_token, "token123");
    }

    #[test]
    fn sort_order_deterministic() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        // 01 sets timeout to 100, 99 overrides to 200
        fs::write(conf_d.join("01-first.toml"), "timeout_seconds = 100\n").unwrap();
        fs::write(conf_d.join("99-last.toml"), "timeout_seconds = 200\n").unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.timeout_seconds, 200);
    }

    #[test]
    fn invalid_toml_in_dropin_errors_with_filename() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(conf_d.join("bad.toml"), "this is not valid toml {{{").unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let err = Config::load(&path).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("bad.toml"),
            "error should mention filename: {}",
            msg
        );
    }

    #[test]
    fn hidden_files_and_non_toml_skipped() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        // These should all be ignored
        fs::write(conf_d.join(".hidden.toml"), "timeout_seconds = 999\n").unwrap();
        fs::write(conf_d.join("readme.txt"), "timeout_seconds = 999\n").unwrap();
        fs::write(conf_d.join("notes.md"), "timeout_seconds = 999\n").unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.timeout_seconds, 30); // unchanged from base
    }

    #[test]
    fn merge_toml_values_overlay_wins_for_non_tables() {
        let base: Value = "hello".into();
        let overlay: Value = "world".into();
        assert_eq!(
            merge_toml_values(base, overlay),
            Value::String("world".into())
        );
    }

    #[test]
    fn limits_partial_override() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(
            conf_d.join("limits.toml"),
            "[limits]\nstdin_preview_bytes = 4096\n",
        )
        .unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.limits.max_stdin_bytes, 1024); // from base
        assert_eq!(config.limits.stdin_preview_bytes, 4096); // from drop-in
    }

    #[test]
    fn config_holder_returns_config() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let holder = ConfigHolder::new(&path).unwrap();
        let config = holder.config();
        assert_eq!(config.timeout_seconds, 30);
        assert_eq!(config.allowlist, vec!["apt list", "systemctl status"]);
    }

    #[test]
    fn config_holder_no_reload_when_disabled() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let holder = ConfigHolder::new(&path).unwrap();
        assert!(!holder.config().hot_reload);

        // Modify the file
        fs::write(
            tmp.path().join("aisudo.toml"),
            BASE_CONFIG.to_string() + "\ntimeout_seconds = 999\n",
        )
        .unwrap();

        // Should still return old config since hot_reload is false
        assert_eq!(holder.config().timeout_seconds, 30);
    }

    const HOT_RELOAD_CONFIG: &str = r#"
socket_path = "/tmp/test.sock"
db_path = "/tmp/test.db"
timeout_seconds = 30
allowlist = ["apt list", "systemctl status"]
hot_reload = true

[telegram]
bot_token = "token123"
chat_id = 42

[limits]
max_stdin_bytes = 1024
"#;

    #[test]
    fn config_holder_reloads_when_enabled() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), HOT_RELOAD_CONFIG);
        let holder = ConfigHolder::new(&path).unwrap();
        assert!(holder.config().hot_reload);
        assert_eq!(holder.config().timeout_seconds, 30);

        // Sleep briefly so mtime changes (filesystem granularity)
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Modify the file with a new timeout
        let updated = HOT_RELOAD_CONFIG.replace("timeout_seconds = 30", "timeout_seconds = 999");
        fs::write(tmp.path().join("aisudo.toml"), &updated).unwrap();

        // Should pick up the new value
        assert_eq!(holder.config().timeout_seconds, 999);
    }

    #[test]
    fn config_holder_survives_bad_reload() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), HOT_RELOAD_CONFIG);
        let holder = ConfigHolder::new(&path).unwrap();
        assert_eq!(holder.config().timeout_seconds, 30);

        // Sleep briefly so mtime changes
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Write invalid TOML
        fs::write(tmp.path().join("aisudo.toml"), "this is not valid {{{").unwrap();

        // Should return the old config without panicking
        let config = holder.config();
        assert_eq!(config.timeout_seconds, 30);
    }

    #[test]
    fn max_temp_rule_duration_default() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.limits.max_temp_rule_duration_seconds, 86400);
    }

    #[test]
    fn minimal_config_uses_all_defaults() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), "");
        let config = Config::load(&path).unwrap();
        assert_eq!(
            config.socket_path.to_str().unwrap(),
            "/var/run/aisudo/aisudo.sock"
        );
        #[cfg(target_os = "macos")]
        assert_eq!(config.db_path.to_str().unwrap(), "/var/db/aisudo/aisudo.db");
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            config.db_path.to_str().unwrap(),
            "/var/lib/aisudo/aisudo.db"
        );
        assert_eq!(config.timeout_seconds, 60);
        assert!(config.allowlist.is_empty());
        assert!(config.telegram.is_none());
        assert!(!config.hot_reload);
        assert_eq!(config.limits.max_stdin_bytes, 10 * 1024 * 1024);
        assert_eq!(config.limits.stdin_preview_bytes, 2048);
        assert_eq!(config.limits.max_temp_rule_duration_seconds, 86400);
    }

    #[test]
    fn merge_allowlist_non_array_overlay() {
        let base = Value::Array(vec!["a".into()]);
        let overlay = Value::String("replaced".into());
        let result = merge_allowlist(base, overlay);
        assert_eq!(result, Value::String("replaced".into()));
    }

    #[test]
    fn collect_config_mtimes_with_conf_d() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(conf_d.join("test.toml"), "timeout_seconds = 1\n").unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);

        let mtimes = collect_config_mtimes(Path::new(&path));
        assert_eq!(mtimes.len(), 2);
    }

    #[test]
    fn collect_config_mtimes_skips_hidden_and_non_toml() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(conf_d.join(".hidden.toml"), "").unwrap();
        fs::write(conf_d.join("readme.txt"), "").unwrap();
        fs::write(conf_d.join("valid.toml"), "timeout_seconds = 1\n").unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);

        let mtimes = collect_config_mtimes(Path::new(&path));
        assert_eq!(mtimes.len(), 2);
    }

    #[test]
    fn collect_config_mtimes_no_conf_d() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);

        let mtimes = collect_config_mtimes(Path::new(&path));
        assert_eq!(mtimes.len(), 1);
    }

    #[test]
    fn bitwarden_config_from_toml() {
        let tmp = TempDir::new().unwrap();
        let config_content = r#"
socket_path = "/tmp/test.sock"
db_path = "/tmp/test.db"

[telegram]
bot_token = "token123"
chat_id = 42

[bitwarden]
session_log_dir = "/home/rich/sessions"
auto_lock_timeout = 1800
scrub_delay = 300
"#;
        let path = write_main_config(tmp.path(), config_content);
        let config = Config::load(&path).unwrap();
        let bw = config.bitwarden.unwrap();
        assert!(bw.enabled);
        assert_eq!(bw.bw_binary.to_str().unwrap(), "/usr/bin/bw");
        assert_eq!(bw.auto_lock_timeout, 1800);
        assert_eq!(bw.scrub_delay, 300);
        assert_eq!(bw.scrub_interval, 30); // default
        assert_eq!(bw.session_log_dir.to_str().unwrap(), "/home/rich/sessions");
        assert_eq!(bw.web_ui_port, 8377); // default
        assert_eq!(bw.max_requests_per_minute, 10); // default
        assert_eq!(bw.max_password_attempts, 5); // default
    }

    #[test]
    fn bitwarden_config_absent() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert!(config.bitwarden.is_none());
    }

    #[test]
    fn max_temp_rule_duration_override() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(
            conf_d.join("limits.toml"),
            "[limits]\nmax_temp_rule_duration_seconds = 7200\n",
        )
        .unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.limits.max_temp_rule_duration_seconds, 7200);
        assert_eq!(config.limits.max_stdin_bytes, 1024); // unchanged from base
    }

    // ===== Rate Limit Configuration Tests =====

    #[test]
    fn rate_limit_defaults() {
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), "");
        let config = Config::load(&path).unwrap();
        assert_eq!(config.limits.rate_limit_requests, 30);
        assert_eq!(config.limits.rate_limit_window_seconds, 60);
        assert!(!config.limits.rate_limit_count_allowlisted);
        assert_eq!(config.limits.rate_limit_mode, RateLimitMode::PerUser);
    }

    #[test]
    fn rate_limit_custom_values() {
        let tmp = TempDir::new().unwrap();
        let config_content = r#"
        [limits]
        rate_limit_requests = 100
        rate_limit_window_seconds = 300
        rate_limit_count_allowlisted = true
        rate_limit_mode = "global"
        "#;
        let path = write_main_config(tmp.path(), config_content);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.limits.rate_limit_requests, 100);
        assert_eq!(config.limits.rate_limit_window_seconds, 300);
        assert!(config.limits.rate_limit_count_allowlisted);
        assert_eq!(config.limits.rate_limit_mode, RateLimitMode::Global);
    }

    #[test]
    fn rate_limit_mode_per_user_parsing() {
        let tmp = TempDir::new().unwrap();
        let config_content = r#"
        [limits]
        rate_limit_mode = "per_user"
        "#;
        let path = write_main_config(tmp.path(), config_content);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.limits.rate_limit_mode, RateLimitMode::PerUser);
    }

    #[test]
    fn rate_limit_partial_override() {
        let tmp = TempDir::new().unwrap();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(
            conf_d.join("rate_limits.toml"),
            "[limits]\nrate_limit_requests = 50\n",
        )
        .unwrap();

        let path = write_main_config(tmp.path(), BASE_CONFIG);
        let config = Config::load(&path).unwrap();
        assert_eq!(config.limits.rate_limit_requests, 50);
        assert_eq!(config.limits.rate_limit_window_seconds, 60); // default
    }

    // ===== Bootstrap default-config tests (todo #1540) =====

    #[test]
    fn bootstrap_installs_default_config_when_absent() {
        let tmp = TempDir::new().unwrap();
        // Nested, not-yet-existing directory - exercises the parent-dir
        // creation path too (mirrors a fresh host where /etc/aisudo doesn't
        // exist yet).
        let path = tmp.path().join("nested").join("aisudo.toml");
        assert!(!path.exists());

        let holder = ConfigHolder::new(path.to_str().unwrap()).unwrap();

        // The file now exists with exactly the shipped example's content -
        // single source of truth, no separate hand-synced bootstrap file.
        let written = fs::read_to_string(&path).unwrap();
        assert_eq!(written, DEFAULT_CONFIG);

        // And it's genuinely usable: safe defaults, no backend configured
        // (the daemon still starts on top of this and denies anything that
        // would need one - see main.rs and socket.rs::is_configured - but
        // the file itself parses and holds sane values).
        let config = holder.config();
        assert!(config.allowlist.is_empty());
        assert!(config.telegram.is_none());
        assert!(config.askgw.is_none());
        assert!(config.askgw_http.is_none());
    }

    #[test]
    #[cfg(unix)]
    fn bootstrap_default_config_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("aisudo.toml");

        ConfigHolder::new(path.to_str().unwrap()).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn bootstrap_never_overwrites_an_existing_config() {
        let tmp = TempDir::new().unwrap();
        let custom = "socket_path = \"/tmp/operators-own.sock\"\ntimeout_seconds = 12345\n";
        let path = write_main_config(tmp.path(), custom);

        let holder = ConfigHolder::new(&path).unwrap();

        // File on disk is untouched.
        assert_eq!(fs::read_to_string(&path).unwrap(), custom);
        // And the operator's own values are what got loaded, not the defaults.
        assert_eq!(holder.config().timeout_seconds, 12345);
    }

    #[test]
    fn bootstrap_is_race_safe_against_a_concurrent_writer() {
        // Simulates two daemon instances racing to bootstrap the same path:
        // ensure_default_config must never clobber a file that appeared
        // between its own existence check and its write (it doesn't do a
        // separate check-then-write at all - it relies on O_EXCL).
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("aisudo.toml");
        fs::write(&path, "timeout_seconds = 999\n").unwrap();

        ensure_default_config(&path).unwrap();

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "timeout_seconds = 999\n"
        );
    }

    #[test]
    fn default_config_example_has_no_active_backend_or_allowlist() {
        // Regression guard: DEFAULT_CONFIG is aisudo.toml.example, embedded
        // verbatim as the fresh-host bootstrap file. If a future edit to
        // that file ever uncomments a real backend or a populated allowlist,
        // this must fail loudly - shipping either by default is exactly
        // what todo #1540 requires NOT doing (safe-by-default, and no
        // silently-broken backend that starts but never actually asks
        // anyone anything).
        let tmp = TempDir::new().unwrap();
        let path = write_main_config(tmp.path(), DEFAULT_CONFIG);
        let config = Config::load(&path).unwrap();

        assert!(config.allowlist.is_empty());
        assert!(config.denylist.is_empty());
        assert!(config.allowlist_per_user.is_empty());
        assert!(config.telegram.is_none());
        assert!(config.askgw.is_none());
        assert!(config.askgw_http.is_none());
    }

    #[test]
    fn default_config_example_is_fully_commented() {
        // Regression guard for todo #1541: the shipped example is pure
        // documentation that happens to also be the bootstrap default - every
        // line is either blank or a comment, with zero active (uncommented)
        // key/value pairs or table headers. Every field the daemon reads is
        // serde-defaulted (proven by the tests above successfully loading
        // this content), so nothing needs to be active for the file to be a
        // valid, safe-by-default config. If a future edit uncomments any
        // line, this catches it even if the uncommented value happens to
        // match the compiled-in default (which the two tests above,
        // asserting on parsed *values*, would not catch).
        for (i, line) in DEFAULT_CONFIG.lines().enumerate() {
            let trimmed = line.trim_start();
            assert!(
                trimmed.is_empty() || trimmed.starts_with('#'),
                "aisudo.toml.example line {} is active (not blank/commented): {line:?}",
                i + 1
            );
        }
    }

    #[test]
    fn askgw_http_endpoint_only_still_parses() {
        // A pre-#2742 config: only `endpoint`, no fallback/connect timeout.
        let c: AskgwHttpConfig =
            toml::from_str("endpoint = \"http://a:1\"\napi_key = \"k\"\n").unwrap();
        assert_eq!(c.endpoints(), vec!["http://a:1".to_string()]);
        assert_eq!(c.connect_timeout_seconds, 5);
    }

    #[test]
    fn askgw_http_fallback_endpoint_comes_second() {
        let c: AskgwHttpConfig = toml::from_str(
            "endpoint = \"http://lan:1\"\nfallback_endpoint = \"http://ts:1\"\napi_key = \"k\"\nconnect_timeout_seconds = 2\n",
        )
        .unwrap();
        assert_eq!(
            c.endpoints(),
            vec!["http://lan:1".to_string(), "http://ts:1".to_string()]
        );
        assert_eq!(c.connect_timeout_seconds, 2);
    }
}
