# sudo-lineage

A PAM hook that records who asked for each `sudo`.

## Why

The sudo log says what ran as root. On a machine where coding agents, timers and people share one user
account, it does not say which of them asked. Before you can cut passwordless sudo down to a short
allow-list, you need to know who uses what.

This hook writes one JSON line for every sudo, with:

- the user who asked and the target user;
- the command, with secret-looking values replaced by `<R>`;
- the chain of parent processes, up to the session root;
- the cgroup, the audit login uid and the session id;
- a few environment names that identify a session (a tmux pane, an SSH connection, a systemd invocation,
  a Claude Code session), and nothing else from the environment.

## Read it before you install it

It runs as root on every sudo. It is 93 lines of bash; read them. The design rules are in its header:

- sudo never waits for it more than 2 seconds, and its exit code is always 0;
- the log path is fixed in the script, with no environment override;
- it never reads the command line or the environment of the parent processes, only their name and ids;
- it reads sudo's own environment and keeps only the names on a short list.

## Install

```
sudo install -m 0755 sudo-lineage /usr/local/sbin/sudo-lineage
```

Then add this as the last line of `/etc/pam.d/sudo` and `/etc/pam.d/sudo-i`:

```
session optional pam_exec.so quiet seteuid type=open_session /usr/local/sbin/sudo-lineage
```

The log is `/var/log/sudo-lineage.jsonl`. To remove the hook:

```
sudo sed -i '\#/usr/local/sbin/sudo-lineage#d' /etc/pam.d/sudo /etc/pam.d/sudo-i
```

I did not run those commands from this repository. On my machine an earlier copy of the same script has
been installed that way since November 2026.

## What a line looks like

This line is real, but it does not come from a real sudo. The test harness runs the hook from a small
Python process that plays the part of sudo, so the command has two extra elements before `systemctl`. The
harness passed `--token abc123-secret`; the log has `<R>`.

```json
{
    "ts": "2026-12-02T19:15:04+0000",
    "sudo_pid": "2146400",
    "ruser": "deploy",
    "user": "root",
    "tty": "/dev/pts/3",
    "service": "sudo",
    "cgroup": "/user.slice/user-1001.slice/user@1001.service/app.slice/run-u6881.service",
    "auid": "1001",
    "ses": "1",
    "argv": [
        "sudo",
        "-c",
        "import subprocess, sys; subprocess.run(['/bin/bash', sys.argv[1]], env={'PAM_TYPE': 'open_sessio...",
        "/tmp/tmp.R0lXAzBdil/hook",
        "systemctl",
        "restart",
        "nginx",
        "--token",
        "<R>"
    ],
    "env": {
        "TMUX_PANE": "%2"
    },
    "anc": [
        "2146371:python3",
        "2146357:bash",
        "2035:systemd"
    ],
    "anchor": "",
    "anchor_cwd": ""
}
```

## Tests

`bash test.sh` needs no root and no PAM. It runs a copy of the hook whose log path points at a temp file.
This is its real output:

```
PASS the hook exits 0
PASS one line was logged, and it is valid JSON
PASS it records the user who asked and the target user
PASS it records the command that was asked for
PASS it records the chain of parent processes
PASS allow-listed environment names are kept
PASS other environment variables are not logged
PASS the value after --token is redacted
PASS NAME=value pairs with secret names are redacted
PASS a long token-shaped argument is redacted
PASS a long argument is cut
PASS at most 12 arguments are kept
PASS quotes and backslashes still give valid JSON
PASS any other PAM event is ignored
PASS it returns quickly (under 2 seconds; took 0.02s)
15 passed, 0 failed
```

To see that the tests can fail, I broke the `--token` rule in a copy. One test went red.

## Limits

- **The tests do not go through PAM.** They check what the hook writes, not that pam_exec calls it. That
  part I know only from the installed copy on my machine.
- **Redaction is a list of patterns.** It catches common flag names, `NAME=value` pairs with secret-looking
  names, and long token-shaped strings. A secret that looks like an ordinary word passes. Keep the log
  root-only.
- **At most 12 arguments, 96 characters each.** Long commands are cut.
- **The parent chain is names and ids at that instant.** A parent that has already exited is missing.
- **It logs, it does not block.** Nothing is denied.
- **The log grows.** Add it to logrotate.
- Linux only, with `pam_exec`. Tested on Ubuntu 24.04, bash 5.2.

## Licence

MIT. See [LICENSE](LICENSE).

Fernando Gutiérrez Pardo
