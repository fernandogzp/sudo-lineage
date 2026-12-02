#!/bin/bash
# shellcheck disable=SC2016,SC2034  # the checks are evaluated later, on purpose
# Tests for sudo-lineage. No root and no PAM: each test runs a copy of the hook whose log path points at a temp
# file, from a parent process that plays the part of sudo. The hook then reads that parent, as it would read sudo.
# Run: bash test.sh
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
sed "s#^LOG=/var/log/sudo-lineage.jsonl#LOG=$T/log.jsonl#" "$here/sudo-lineage" > "$T/hook"
grep -q "^LOG=$T/log.jsonl" "$T/hook" || { echo "FAIL could not point the copy at a temp log"; exit 1; }
ok=0; bad=0
check() { if eval "$2"; then echo "PASS $1"; ok=$((ok+1)); else echo "FAIL $1"; bad=$((bad+1)); fi; }
# as_sudo ARGS...: a python process whose own argv is "sudo ARGS..." runs the hook as its child, like pam_exec would
as_sudo() {
  python3 - "$T/hook" "$@" <<'PY'
import os, subprocess, sys
hook, argv = sys.argv[1], sys.argv[2:]
code = ("import subprocess, sys, time; t = time.time(); "
        "rc = subprocess.run(['/bin/bash', sys.argv[1]], env={'PAM_TYPE': sys.argv[2], 'PAM_USER': 'root', "
        "'PAM_RUSER': 'tester', 'PAM_SERVICE': 'sudo', 'PATH': '/usr/bin:/bin'}).returncode; "
        "print(rc, round(time.time() - t, 2))")
env = {"PATH": "/usr/bin:/bin", "TMUX_PANE": "%7", "MY_API_TOKEN": "leak-me-0123456789", "INVOCATION_ID": "abc123"}
r = subprocess.run([sys.executable, "-c", code, hook, os.environ.get("PAM_TYPE_FOR_TEST", "open_session"), *argv],
                   env=env, capture_output=True, text=True)
print(r.stdout.strip() or r.stderr.strip())
PY
}
last() { tail -n 1 "$T/log.jsonl"; }
field() { last | python3 -c "import json,sys; d=json.load(sys.stdin); print(json.dumps(d$1))"; }

out=$(as_sudo systemctl restart nginx)
check "the hook exits 0"                                   '[ "${out%% *}" = 0 ]'
check "one line was logged, and it is valid JSON"          '[ "$(wc -l < "$T/log.jsonl")" = 1 ] && last | python3 -m json.tool > /dev/null'
check "it records the user who asked and the target user"  '[ "$(field "[\"ruser\"]")" = "\"tester\"" ] && [ "$(field "[\"user\"]")" = "\"root\"" ]'
check "it records the command that was asked for"          'last | grep -q "\"systemctl\",\"restart\",\"nginx\""'
check "it records the chain of parent processes"           '[ "$(field "[\"anc\"]" | python3 -c "import json,sys; print(len(json.load(sys.stdin)) >= 1)")" = True ]'
check "allow-listed environment names are kept"            '[ "$(field "[\"env\"][\"TMUX_PANE\"]")" = "\"%7\"" ] && [ "$(field "[\"env\"][\"INVOCATION_ID\"]")" = "\"abc123\"" ]'
check "other environment variables are not logged"         '! grep -q "leak-me-0123456789\|MY_API_TOKEN" "$T/log.jsonl"'

as_sudo curl --token s3cr3t-value-123 https://example.org > /dev/null
check "the value after --token is redacted"                'last | grep -q "\"--token\",\"<R>\"" && ! grep -q "s3cr3t-value-123" "$T/log.jsonl"'
as_sudo env API_KEY=abcd1234 PASSWORD=hunter2 true > /dev/null
check "NAME=value pairs with secret names are redacted"    '! grep -q "abcd1234\|hunter2" "$T/log.jsonl"'
as_sudo cat 0123456789abcdefABCDEF0123456789abcdef > /dev/null
check "a long token-shaped argument is redacted"           '! grep -q "0123456789abcdefABCDEF0123456789abcdef" "$T/log.jsonl"'
long=$(printf 'x%.0s' $(seq 300))
as_sudo echo "$long" > /dev/null
check "a long argument is cut"                             '[ "$(last | wc -c)" -lt 1500 ]'
as_sudo a b c d e f g h i j k l m n o p > /dev/null
check "at most 12 arguments are kept"                      '[ "$(field "[\"argv\"]" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")" = 12 ]'
as_sudo printf 'a"b\\c' > /dev/null
check "quotes and backslashes still give valid JSON"       'last | python3 -m json.tool > /dev/null'

n=$(wc -l < "$T/log.jsonl")
out=$(PAM_TYPE_FOR_TEST=close_session as_sudo true)
check "any other PAM event is ignored"                     '[ "${out%% *}" = 0 ] && [ "$(wc -l < "$T/log.jsonl")" = "$n" ]'
t=$(as_sudo true | awk "{print \$2}")
check "it returns quickly (under 2 seconds; took ${t}s)"   'python3 -c "import sys; sys.exit(0 if float(\"$t\") < 2 else 1)"'
echo "$ok passed, $bad failed"; [ "$bad" = 0 ]
