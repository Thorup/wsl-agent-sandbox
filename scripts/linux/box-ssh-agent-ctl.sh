#!/usr/bin/env bash
set -euo pipefail

# Root-only helper to manage the upstream ssh-agent lifecycle for mode: "agent-proxy".
# Supports ensure-upstream (used by box-seed-secrets.sh and systemd ExecStartPre)
# and stop-upstream (used when clearing secrets or disabling agent-proxy).

SSH_AGENT_KEYS_FILE="${SSH_AGENT_KEYS_FILE:-/etc/wsl-agent-sandbox/ssh-agent-keys.json}"
SSH_AGENT_ALLOWLIST_FILE="${SSH_AGENT_ALLOWLIST_FILE:-/etc/wsl-agent-sandbox/ssh-agent-allowlist.json}"
SSH_AGENT_DIR="${SSH_AGENT_DIR:-/run/box-root/ssh-agent}"
SSH_AGENT_UPSTREAM_SOCK="${SSH_AGENT_UPSTREAM_SOCK:-${SSH_AGENT_DIR}/upstream.sock}"
SSH_AGENT_PID_FILE="${SSH_AGENT_PID_FILE:-${SSH_AGENT_DIR}/upstream.pid}"

write_pid_file() {
  local pid_val="$1"
  python3 - "${SSH_AGENT_PID_FILE}" "${pid_val}" <<'PYEOF'
import os
import sys

pid_file, raw_pid = sys.argv[1], sys.argv[2].strip()
if not raw_pid.isdigit() or int(raw_pid) <= 1:
    raise SystemExit(f"Refusing invalid ssh-agent PID: {raw_pid!r}")

parent = os.path.dirname(os.path.abspath(pid_file))
os.makedirs(parent, mode=0o700, exist_ok=True)
if os.path.islink(parent):
    raise SystemExit(f"Refusing symlink parent directory at {parent}")
if os.path.islink(pid_file) or os.path.isdir(pid_file):
    raise SystemExit(f"Refusing symlink or directory at {pid_file}")

parent_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
tmp_name = f".upstream.pid.tmp.{os.getpid()}"
fd = None
try:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
    os.fchmod(fd, 0o600)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        os.fchown(fd, 0, 0)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        fd = None
        f.write(f"{int(raw_pid)}\n")
        f.flush()
    os.replace(tmp_name, os.path.basename(pid_file), src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
finally:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass
    os.close(parent_fd)
PYEOF
}

stop_upstream_by_pid() {
  if [[ ! -f "${SSH_AGENT_PID_FILE}" ]] || [[ -L "${SSH_AGENT_PID_FILE}" ]]; then
    return 0
  fi
  python3 - "${SSH_AGENT_PID_FILE}" "${SSH_AGENT_UPSTREAM_SOCK}" <<'PYEOF'
import os
import signal
import sys
import time

pid_file, expected_sock = sys.argv[1], sys.argv[2]
try:
    if os.path.islink(pid_file):
        raise SystemExit(0)
    with open(pid_file, "r", encoding="utf-8") as f:
        raw_pid = f.read().strip()
except OSError:
    raise SystemExit(0)

if not raw_pid.isdigit():
    raise SystemExit(0)
pid = int(raw_pid)
if pid <= 1:
    raise SystemExit(0)

expected_uid = os.geteuid()

def _is_verified_upstream_agent(target_pid):
    proc_dir = f"/proc/{target_pid}"
    try:
        with open(os.path.join(proc_dir, "comm"), "r", encoding="utf-8", errors="replace") as f:
            if f.read().strip() != "ssh-agent":
                return False
        uid_ok = False
        with open(os.path.join(proc_dir, "status"), "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 3 and int(parts[1]) == expected_uid and int(parts[2]) == expected_uid:
                        uid_ok = True
                    break
        if not uid_ok:
            return False
        if expected_sock:
            with open(os.path.join(proc_dir, "cmdline"), "rb") as f:
                args = [a.decode("utf-8", errors="replace") for a in f.read().split(b"\x00") if a]
            if expected_sock not in args:
                return False
        return True
    except (OSError, ValueError):
        return False

if not _is_verified_upstream_agent(pid):
    raise SystemExit(0)

try:
    os.kill(pid, signal.SIGTERM)
except OSError:
    raise SystemExit(0)

for _ in range(20):
    try:
        os.kill(pid, 0)
    except OSError:
        raise SystemExit(0)
    time.sleep(0.05)

if _is_verified_upstream_agent(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
PYEOF
}

count_allowlist_blobs() {
  if [[ ! -f "${SSH_AGENT_ALLOWLIST_FILE}" ]]; then
    echo 0
    return 0
  fi
  python3 - "${SSH_AGENT_ALLOWLIST_FILE}" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        data = json.load(f)
    blobs = data.get("allowedKeyBlobsHex", []) if isinstance(data, dict) else []
    print(len(blobs) if isinstance(blobs, list) else 0)
except Exception:
    print(0)
PYEOF
}

ensure_upstream() {
  local allowlist_count
  allowlist_count="$(count_allowlist_blobs)"

  local key_count=0
  if [[ -f "${SSH_AGENT_KEYS_FILE}" ]]; then
    key_count="$(python3 - "${SSH_AGENT_KEYS_FILE}" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        data = json.load(f)
    svcs = data.get("services", {}) if isinstance(data, dict) else {}
    count = 0
    if isinstance(svcs, dict):
        for items in svcs.values():
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and item.get("privateKey"):
                        count += 1
    print(count)
except Exception:
    print(0)
PYEOF
)"
  fi

  if [[ "${key_count}" -eq 0 ]]; then
    if [[ "${allowlist_count}" -gt 0 ]]; then
      printf '%s\n' "ERROR: ${SSH_AGENT_ALLOWLIST_FILE} has ${allowlist_count} allowed key(s), but ${SSH_AGENT_KEYS_FILE} is missing or has no keys. Run '.\\box.ps1 seed-secrets' to re-seed SSH agent keys." >&2
      return 1
    fi
    return 0
  fi

  local parent_dir
  parent_dir="$(dirname "${SSH_AGENT_DIR}")"
  mkdir -p "${parent_dir}" "${SSH_AGENT_DIR}"
  chmod 0700 "${parent_dir}" "${SSH_AGENT_DIR}"
  if [[ "$(id -u)" -eq 0 ]]; then
    chown 0:0 "${parent_dir}" "${SSH_AGENT_DIR}"
  fi

  local probe_rc=0
  SSH_AUTH_SOCK="${SSH_AGENT_UPSTREAM_SOCK}" ssh-add -l >/dev/null 2>&1 || probe_rc=$?
  if [[ "${probe_rc}" -ne 0 ]] && [[ "${probe_rc}" -ne 1 ]]; then
    stop_upstream_by_pid
    rm -f "${SSH_AGENT_UPSTREAM_SOCK}" "${SSH_AGENT_PID_FILE}"
    local agent_out agent_pid
    agent_out="$(umask 0077 && ssh-agent -s -a "${SSH_AGENT_UPSTREAM_SOCK}")"
    chmod 0600 "${SSH_AGENT_UPSTREAM_SOCK}"
    agent_pid="$(printf '%s\n' "${agent_out}" | sed -n 's/.*SSH_AGENT_PID=\([0-9][0-9]*\).*/\1/p' | head -n 1)"
    if [[ -z "${agent_pid}" ]]; then
      echo "ERROR: failed to parse SSH_AGENT_PID from ssh-agent output" >&2
      return 1
    fi
    write_pid_file "${agent_pid}"
  fi

  python3 - "${SSH_AGENT_KEYS_FILE}" "${SSH_AGENT_UPSTREAM_SOCK}" <<'PYEOF'
import json
import os
import subprocess
import sys

keys_file, sock_path = sys.argv[1], sys.argv[2]
with open(keys_file, "r", encoding="utf-8") as f:
    data = json.load(f)

svcs = data.get("services", {}) if isinstance(data, dict) else {}
keys = []
if isinstance(svcs, dict):
    for items in svcs.values():
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and item.get("privateKey"):
                    keys.append(item["privateKey"])

env = dict(os.environ, SSH_AUTH_SOCK=sock_path)
subprocess.run(["ssh-add", "-D"], env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for priv_key in keys:
    proc = subprocess.run(["ssh-add", "-"], input=priv_key, text=True, env=env, check=False, capture_output=True)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise SystemExit(f"ssh-add failed loading key into upstream ssh-agent: {msg}")
PYEOF
}

stop_upstream() {
  if [[ -S "${SSH_AGENT_UPSTREAM_SOCK}" ]] || [[ -e "${SSH_AGENT_UPSTREAM_SOCK}" ]]; then
    SSH_AUTH_SOCK="${SSH_AGENT_UPSTREAM_SOCK}" ssh-add -D >/dev/null 2>&1 || true
  fi
  stop_upstream_by_pid
  rm -f "${SSH_AGENT_UPSTREAM_SOCK}" "${SSH_AGENT_PID_FILE}" "${SSH_AGENT_KEYS_FILE}" "${SSH_AGENT_ALLOWLIST_FILE}"
}

case "${1:-}" in
  ensure-upstream)
    ensure_upstream
    ;;
  stop-upstream)
    stop_upstream
    ;;
  *)
    echo "Usage: $0 {ensure-upstream|stop-upstream}" >&2
    exit 1
    ;;
esac
