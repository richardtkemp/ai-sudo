# sudo — the allowlist and temporary rules

What runs without asking the approver, and how that changes. For the command line itself,
read `command-forms.md`: an allowlisted command in the wrong form still asks.

## Each host has its own allowlist

The rules live in `/etc/aisudo/aisudo.toml` (`allowlist = [...]`, often empty) and in the
drop-ins `/etc/aisudo/conf.d/*.toml`. The daemon merges every `.toml` drop-in over the base.
Other suffixes (`.bak`, `~`) do not load. **The two hosts have different drop-ins.** A command
that auto-approves on one host can ask on the other. So do not trust a list from memory or
from a doc. Ask the host:

```bash
sudo -l                     # every permanent and temporary rule the daemon has now
ls /etc/aisudo/conf.d/      # which drop-ins exist (filenames show the topic)
sudo -n <cmd>               # would THIS command auto-approve?
```

## Check before you run — `sudo -n`

`sudo -n <cmd>` (`--dry-run`) prints `sudo: command would be auto-approved` or
`sudo: command would require approval` and returns at once. It runs nothing, records nothing
and sends no ask.

Use it before anything that calls sudo **in a loop**: a script, a build target, a deploy.
A headless dotfiles `make dry-run` once sent the approver three asks and then timed out,
because it probed paths with `sudo test -d /etc/...` once per path. One `-n` on a sample
command would have shown that first.

To watch what a run asks for, follow the daemon log (Platforms table in `SKILL.md`).

## Permanent rules — the human installs them

A permanent rule is a drop-in file in `/etc/aisudo/conf.d/`. The key is `allowlist`:

```toml
# /etc/aisudo/conf.d/<topic>.toml
allowlist = [
    "/path/to/my/script.sh",
    "some-command --with-fixed-args",
]
```

`hot_reload = true` on both hosts, so a new or changed drop-in applies on the next request.
No restart.

**You cannot install a drop-in yourself, even with an approval tap.** Claude Code's auto-mode
classifier sees a write into `conf.d` as a security weakening and denies the tool call before
aisudo sees it. The denial is silent to the approver. So:

1. Write the proposed file in `/tmp` and check its TOML.
2. Send it to the human with the reason and the exact install command, for example
   `sudo install -o 0 -g 0 -m 644 /tmp/<topic>.toml /etc/aisudo/conf.d/<topic>.toml`
   (`-g 0`, not `-g root`: macOS has no group named `root`).
3. After the human installs it, confirm with `sudo -n <cmd>`.

**Linux (NUC): most drop-ins come from the dotfiles repo.** A file with the header
`Managed by dotfiles` is a rendered template (`assets/aisudo/templates/conf.d/` in
`/home/rich/git/dotfiles`). Propose the change to the template, not to the installed copy:
a dotfiles run overwrites a hand edit. Check with `grep -l 'Managed by dotfiles' /etc/aisudo/conf.d/*.toml`.

**Operator characters in an argument.** `|`, `>` or `<` strictly inside one quoted argument does
not cause a tap: `docker ps --format "{{.Names}}|{{.Status}}"`. The exception is a command that can
hand the argument to a shell, where the character is live: `docker exec`, `ssh`, `su`, `make`,
`awk`, `timeout`, `bash -c` and similar then ask, even when allowlisted. The daemon knows these by name
(`hands_argument_to_shell` in `socket.rs`). Before you allowlist a script or tool that passes an
argument to a shell and is not on that list, give the entry an argument policy (below).

Keep each entry narrow. Matching is a prefix match on the whole command string, so
`"systemctl"` allows every `systemctl` subcommand. Do not allowlist a command that can run
arbitrary code or write arbitrary files as root (`cp` to any path, an interpreter) unless an
argument policy limits it.

**Argument policies (`[allowlist_args."<entry>"]`).** An entry with a policy auto-approves only
when every argument is a listed flag or a permitted operand. Anything else asks; it is not
denied. The NUC's `apt install` has one: package names and a few flags (`-y`,
`--no-install-recommends`, ...) run without a tap; `-o`, `-c`, a path or `.deb`, or `pkg-`
(remove) asks. So `sudo -l` showing `apt install` does not mean every `apt install` form
auto-approves: check with `sudo -n`. The policy sees each argument with its quotes removed, as the
command receives it, so quoting never changes the answer. A space or a shell-special character
(braces, globs, `~`, `|`) asks unless the entry lists it in `[allowlist_args_extra_chars]`. Keys and
rules: `aisudo.toml.example`.

**Rules for another user (`[allowlist_run_as]`).** A rule says which user it runs as. A normal
entry means root, so `sudo -u rich <cmd>` still asks even when `<cmd>` is allowlisted. The reverse
also holds: an entry for `rich` does not cover root or any other user.

```toml
[allowlist_run_as]
rich = ["some-tool list"]
```

The key is the target user, not the requester (that is `allowlist_per_user`). Matching and
`allowlist_args` work as for a normal entry. Two drop-ins that name the same user do not merge:
the later file replaces the list. `sudo -l` prints these rules in their own section.

## Temporary rules

A time-limited rule. The approver approves it like any other request. Write the command the
way you would run it: everything after the options is **one** pattern.

```bash
sudo --request-rule --duration 14400 -r "03:00 foci deploy on the NUC" make -C /home/rich/git/foci update
sudo --request-rule --duration 3600 -r "timeshift access for disk cleanup" timeshift
```

The first example gives the one pattern `make -C /home/rich/git/foci update`. It does not
allow `make install`. Matching is the same prefix match as the allowlist, so the pattern also
allows that command with more arguments after it. Quotes are not needed. A single quoted
argument (`"make -C /x update"`) is used as given, as before.

**One request gives one pattern.** For two commands, send two requests. Before ai-sudo #3270
every word became its own pattern, so the first example gave the rules `make`, `-C`,
`/home/rich/git/foci` and `update`: any `make` as root, with no tap. A client older than that
fix still does this. Check the patterns line that the client prints, and the approval ask.

If approved, the pattern auto-approves for that many seconds (the daemon caps it with
`max_temp_rule_duration_seconds`). No file and no restart. `sudo -l` shows active temp rules
and their ids.
A temp rule means "as root": it does not auto-approve `-u`, and it cannot be requested for another user.
A temp rule has the allowlist's quoted-operator guard: `ls ';' touch x` still goes to a human.

### End a temp rule early

```bash
sudo --revoke-rule              # list your active temp rules and their ids; ends nothing
sudo --revoke-rule 3f2a         # end the rule whose id starts with 3f2a
sudo --revoke-rule all          # end all your active temp rules
```

No tap: revoking only removes privilege. It acts only on your own rules. An id prefix that
matches no rule or more than one rule is refused, and nothing ends. End a rule when the work
it was for is done.
