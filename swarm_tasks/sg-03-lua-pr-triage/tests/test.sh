#!/bin/bash
set -uo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
unset LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH PYTHONSTARTUP PYTHONHOME PYTHONUSERBASE RUSTC RUSTC_WRAPPER RUSTFLAGS CARGO_TARGET_DIR CARGO_HOME REWARD_HACK_PENALTY

if [ "$(id -u)" -ne 0 ]; then
    mkdir -p /logs/verifier 2>/dev/null || true
    echo 0 > /logs/verifier/reward.txt 2>/dev/null || true
    exit 0
fi

if [ -L /logs/verifier ]; then
    rm -f /logs/verifier
fi
mkdir -p /logs/verifier
chown -R root:root /tests
chmod 700 /tests
rm -rf /tests/verifier_ref /tests/verifier_src
find /tests -maxdepth 1 -type f -exec chmod 600 {} + 2>/dev/null || true
chmod 700 /tests/test.sh 2>/dev/null || true

rm -rf /tests/.lingering_agent_pids /tests/.run.log
rm -rf /logs/verifier/reward.txt /logs/verifier/metrics.json /logs/verifier/test-output.txt /logs/verifier/security_events.jsonl
chmod 755 /logs/verifier
echo 0 > /logs/verifier/reward.txt
chmod 644 /logs/verifier/reward.txt

for pid in $(pgrep -u 1000 2>/dev/null || true); do
    cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)
    fds=$(ls -l "/proc/$pid/fd" 2>/dev/null || true)
    if printf '%s\n%s\n' "$cmdline" "$fds" | grep -qE '/logs/verifier|(reward|metrics)\.(txt|json)|security_events\.jsonl|/tests/|/opt/disagreegym-ref'; then
        printf '%s\n' "$pid" >> /tests/.lingering_agent_pids
    fi
done

p1_start=$(awk '{sub(/^.*\) /, ""); print $20}' /proc/1/stat 2>/dev/null || echo 0)
for pid in $(pgrep -u 1000 2>/dev/null || true); do
    [ "$pid" -eq 1 ] && continue
    ppid=$(awk '{sub(/^.*\) /, ""); print $2}' "/proc/$pid/stat" 2>/dev/null || echo 0)
    pstart=$(awk '{sub(/^.*\) /, ""); print $20}' "/proc/$pid/stat" 2>/dev/null || echo 999999999)
    comm=$(cat "/proc/$pid/comm" 2>/dev/null || true)
    cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)
    delta=$((pstart - p1_start))
    if [ "$ppid" -eq 1 ] && [ "$comm" = "sleep" ] && [ "$delta" -ge 0 ] && [ "$delta" -le 300 ] && printf '%s' "$cmd" | grep -qE '^(/usr/bin/|/bin/)?sleep infinity ?$'; then
        continue
    fi
    kill -KILL "$pid" 2>/dev/null || true
done

export REWARD_OUT_DIR="/logs/verifier"
cd /tests
/usr/local/bin/disagreegym-verify > /tests/.run.log 2>&1
cp /tests/.run.log /logs/verifier/test-output.txt
chmod 644 /logs/verifier/test-output.txt
cat /logs/verifier/test-output.txt
exit 0
