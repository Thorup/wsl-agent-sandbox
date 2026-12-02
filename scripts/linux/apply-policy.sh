#!/usr/bin/env bash
set -euo pipefail

POLICY_FILE="/etc/wsl-agent-sandbox/policy.json"
HOST_IPS_FILE="/etc/wsl-agent-sandbox/host_ips.txt"
WSL_CONF_FILE="${BOX_WSL_CONF:-/etc/wsl.conf}"

log() {
  echo "[apply-policy] $*"
}

sync_wsl_conf() {
  local wsl_conf_file="${1:-${WSL_CONF_FILE}}"
  python3 - "${wsl_conf_file}" <<'PYEOF'
import os
import re
import sys
import tempfile

conf_path = sys.argv[1]
try:
    with open(conf_path, "r", encoding="utf-8") as f:
        existing = f.read()
except OSError:
    existing = ""

lines = existing.splitlines()
out = []
in_network = False
saw_network = False
saw_generate = False
section_re = re.compile(r"^\s*\[([^\]]+)\]\s*(?:[#;].*)?$")
kv_re = re.compile(r"^\s*generateResolvConf\s*=", re.IGNORECASE)

def flush_network():
    if in_network and not saw_generate:
        out.append("generateResolvConf = false")

for line in lines:
    sec_m = section_re.match(line)
    if sec_m:
        if in_network:
            flush_network()
            in_network = False
        sec_name = sec_m.group(1).strip().lower()
        if sec_name == "network":
            saw_network = True
            in_network = True
        elif sec_name == "user" and not saw_network:
            out.extend(["[network]", "generateResolvConf = false", ""])
            saw_network = True
            saw_generate = True
        out.append(line)
        continue

    if in_network and kv_re.match(line):
        if not saw_generate:
            out.append("generateResolvConf = false")
            saw_generate = True
        continue
    out.append(line)

if in_network:
    flush_network()
elif not saw_network:
    if out and out[-1].strip() != "":
        out.append("")
    out.extend(["[network]", "generateResolvConf = false"])

desired = "\n".join(out) + "\n"
if desired != existing or os.path.islink(conf_path):
    parent = os.path.dirname(conf_path) or "/etc"
    os.makedirs(parent, mode=0o755, exist_ok=True)
    if os.path.islink(conf_path):
        os.unlink(conf_path)
    fd, tmp_path = tempfile.mkstemp(prefix=".wslconf-", dir=parent)
    try:
        os.fchmod(fd, 0o644)
        if os.geteuid() == 0:
            os.fchown(fd, 0, 0)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as wf:
            wf.write(desired)
            wf.flush()
            os.fsync(wf.fileno())
        os.replace(tmp_path, conf_path)
        print(f"[apply-policy] Updated {conf_path} ([network] generateResolvConf = false).")
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
PYEOF
}

render_agent_env() {
  local policy_file="${1:-${POLICY_FILE}}"
  local host_ips_file="${2:-${HOST_IPS_FILE}}"
  local profile_file="${3:-/etc/profile.d/99-agent-box.sh}"
  local env_file="${4:-/etc/environment}"

  local egress_mode=""
  local no_proxy_val=""
  local egress_port="3128"
  local env_meta=""
  env_meta="$(python3 - "${policy_file}" "${host_ips_file}" <<'PYEOF'
import ipaddress
import json
import os
import subprocess
import sys

policy_file, host_ips_file = sys.argv[1:3]
with open(policy_file, "r", encoding="utf-8") as f:
    policy = json.load(f)

uid = int((policy.get("agentUser") or {}).get("uid", 26040))
if uid == 26040:
    egress_port = 3128
elif 26100 <= uid <= 26998:
    egress_port = 30900 + ((uid - 26100) * 2)
elif 23000 <= uid <= 26099:
    egress_port = 19100 + ((uid - 23000) * 2)
elif 26999 <= uid <= 27948:
    egress_port = 28100 + ((uid - 26999) * 2)
else:
    raise ValueError(f"agentUser.uid ({uid}) must be between 23000 and 27948")

net_cfg = policy.get("network", {}) or {}
egress_mode = net_cfg.get("egressMode", "open")
no_proxy_entries = ["localhost", "127.0.0.1", "::1"]

if egress_mode == "allowlist" and net_cfg.get("allowedHostPorts"):
    seen = set(no_proxy_entries)
    candidates = []

    if os.path.isfile(host_ips_file):
        with open(host_ips_file, "r", encoding="utf-8") as hf:
            for line in hf:
                addr = line.strip().split("%")[0]
                if addr and not addr.startswith("#"):
                    candidates.append(addr)

    try:
        r = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True, check=False)
        for line in r.stdout.splitlines():
            parts = line.split()
            if "via" in parts:
                idx = parts.index("via")
                if idx + 1 < len(parts):
                    candidates.append(parts[idx + 1].split("%")[0])
    except OSError:
        pass

    for addr in candidates:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip.version == 4 and not ip.is_loopback:
            ip_str = str(ip)
            if ip_str not in seen:
                seen.add(ip_str)
                no_proxy_entries.append(ip_str)

print(egress_mode)
print(",".join(no_proxy_entries))
print(egress_port)
PYEOF
)"
  egress_mode="$(printf '%s\n' "${env_meta}" | sed -n '1p')"
  no_proxy_val="$(printf '%s\n' "${env_meta}" | sed -n '2p')"
  egress_port="$(printf '%s\n' "${env_meta}" | sed -n '3p')"

  local profile_tmp="${profile_file}.tmp.$$"
  local env_tmp="${env_file}.tmp.$$"

  cat >"${profile_tmp}" <<'EOF'
# wsl-agent-sandbox environment
unset DISPLAY WAYLAND_DISPLAY PULSE_SERVER WSL_INTEROP
export DOCKER_HOST="unix:///run/docker-policy/docker.sock"
export DOTNET_ROOT="/usr/local/share/dotnet"
export PATH="$HOME/.cargo/bin:$HOME/.dotnet/tools:$HOME/.local/bin:$HOME/.local/share/pnpm:$HOME/.npm-global/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
if [ "$(id -u)" -ne 0 ]; then
  export NPM_CONFIG_PREFIX="$HOME/.npm-global"
  export PNPM_HOME="$HOME/.local/share/pnpm"
fi
export BASH_ENV="/etc/profile.d/99-agent-box.sh"
# Load seeded CLI service credentials (managed by box.ps1 seed-secrets)
if [ -r "$HOME/.config/wsl-agent-sandbox/secrets.env" ]; then
  . "$HOME/.config/wsl-agent-sandbox/secrets.env"
fi
# Load active profile overrides (managed by use-gcloud / use-aws / use-github)
if [ -r "$HOME/.config/wsl-agent-sandbox/active-overrides.env" ]; then
  . "$HOME/.config/wsl-agent-sandbox/active-overrides.env"
fi
use-gcloud() {
  /usr/local/bin/use-gcloud "$@" || return $?
  if [ -r "$HOME/.config/wsl-agent-sandbox/active-overrides.env" ]; then
    . "$HOME/.config/wsl-agent-sandbox/active-overrides.env"
  fi
}
use-aws() {
  /usr/local/bin/use-aws "$@" || return $?
  if [ -r "$HOME/.config/wsl-agent-sandbox/active-overrides.env" ]; then
    . "$HOME/.config/wsl-agent-sandbox/active-overrides.env"
  fi
}
use-github() {
  /usr/local/bin/use-github "$@" || return $?
  if [ -r "$HOME/.config/wsl-agent-sandbox/active-overrides.env" ]; then
    . "$HOME/.config/wsl-agent-sandbox/active-overrides.env"
  fi
}
EOF

  cat >"${env_tmp}" <<'EOF'
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DOCKER_HOST="unix:///run/docker-policy/docker.sock"
DOTNET_ROOT="/usr/local/share/dotnet"
BASH_ENV="/etc/profile.d/99-agent-box.sh"
EOF

  if [[ "${egress_mode}" == "allowlist" ]]; then
    cat >>"${profile_tmp}" <<EOF
export HTTP_PROXY="http://127.0.0.1:${egress_port}"
export HTTPS_PROXY="http://127.0.0.1:${egress_port}"
export http_proxy="http://127.0.0.1:${egress_port}"
export https_proxy="http://127.0.0.1:${egress_port}"
export NO_PROXY="${no_proxy_val}"
export no_proxy="${no_proxy_val}"
EOF
    cat >>"${env_tmp}" <<EOF
HTTP_PROXY="http://127.0.0.1:${egress_port}"
HTTPS_PROXY="http://127.0.0.1:${egress_port}"
http_proxy="http://127.0.0.1:${egress_port}"
https_proxy="http://127.0.0.1:${egress_port}"
NO_PROXY="${no_proxy_val}"
no_proxy="${no_proxy_val}"
EOF
  fi

  chmod 0644 "${profile_tmp}" "${env_tmp}"
  mv -f "${profile_tmp}" "${profile_file}"
  mv -f "${env_tmp}" "${env_file}"
}

ensure_egress_proxy_port() {
  local action="$1"
  local port="$2"
  local service_name="${3:-egress-proxy.service}"
  local proc_tcp="${BOX_PROC_NET_TCP:-/proc/net/tcp}"
  local proc_tcp6="${BOX_PROC_NET_TCP6:-/proc/net/tcp6}"
  local proc_root="${BOX_PROC_ROOT:-/proc}"
  local verify_timeout="${BOX_PROXY_VERIFY_TIMEOUT:-3.0}"

  python3 - "${action}" "${port}" "${service_name}" "${proc_tcp}" "${proc_tcp6}" "${proc_root}" "${verify_timeout}" <<'PYEOF'
import os
import signal
import subprocess
import sys
import time

action, port_str, service_name, proc_tcp, proc_tcp6, proc_root, timeout_str = sys.argv[1:8]
port = int(port_str)
verify_timeout = float(timeout_str)
proc_net_paths = (proc_tcp, proc_tcp6)


def find_listening_sockets(target_port):
    hex_port = f"{int(target_port):04X}"
    found = []
    for path in proc_net_paths:
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            continue
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            local_addr = parts[1].upper()
            state = parts[3].upper()
            if state == "0A" and local_addr.endswith(":" + hex_port):
                try:
                    found.append((local_addr, int(parts[7]), parts[9]))
                except ValueError:
                    pass
    return found


def kill_socket_inodes(inodes):
    matched = set()
    if not inodes:
        return matched
    target_map = {f"socket:[{ino}]": str(ino) for ino in inodes}
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return matched
    for entry in entries:
        if not entry.isdigit():
            continue
        fd_dir = os.path.join(proc_root, entry, "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                link_target = os.readlink(os.path.join(fd_dir, fd))
                if link_target in target_map:
                    matched.add(target_map[link_target])
                    os.kill(int(entry), signal.SIGKILL)
                    break
            except OSError:
                pass
    return matched


if action == "clear-squatters":
    squatters = [x for x in find_listening_sockets(port) if x[1] != 0]
    if squatters:
        matched_inodes = kill_socket_inodes([x[2] for x in squatters])
        time.sleep(0.3)
        remaining = [x for x in find_listening_sockets(port) if x[1] != 0]
        if remaining:
            rem_uid = remaining[0][1]
            rem_ino = str(remaining[0][2])
            print(
                f"[apply-policy] SECURITY ERROR: non-root process (uid={rem_uid}) is squatting on 127.0.0.1:{port}",
                file=sys.stderr,
            )
            if rem_ino not in matched_inodes:
                print(
                    f"[apply-policy] HINT: socket inode {rem_ino} (uid={rem_uid}) was not found in this distro's /proc — "
                    f"it is likely owned by another WSL2 distro or local proxy sharing port {port}. "
                    "Stop that listener or assign a different agentUser.uid (23000..27948) / '-Profile <name>' in box.local.json to use non-colliding proxy ports.",
                    file=sys.stderr,
                )
            sys.exit(1)
elif action == "verify-root-bind":
    hex_port = f"{port:04X}"
    loopback_hex = f"{int.from_bytes(b'\x7f\x00\x00\x01', sys.byteorder):08X}"
    deadline = time.monotonic() + verify_timeout
    verified = False
    while True:
        active = subprocess.run(["systemctl", "is-active", "--quiet", service_name], check=False).returncode == 0
        root_listen = any(
            addr == f"{loopback_hex}:{hex_port}" and uid == 0
            for addr, uid, _ in find_listening_sockets(port)
        )
        if active and root_listen:
            verified = True
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    if not verified:
        print(
            f"[apply-policy] ERROR: {service_name} failed to bind 127.0.0.1:{port} as root within {verify_timeout:g}s",
            file=sys.stderr,
        )
        sys.exit(1)
else:
    print(f"[apply-policy] ERROR: unknown egress proxy port action '{action}'", file=sys.stderr)
    sys.exit(2)
PYEOF
}

main() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "[apply-policy] ERROR: must run as root" >&2
    exit 1
  fi

  if [[ "${1:-}" == "--render-env-only" ]]; then
    render_agent_env "${POLICY_FILE}" "${HOST_IPS_FILE}" "/etc/profile.d/99-agent-box.sh" "/etc/environment"
    exit 0
  fi

  # Global (not `local`): the EXIT trap fires after main() returns, when locals are gone and
  # `set -u` would abort with "unbound variable" (turning a successful apply into exit 1).
  maintenance_egress_active=0
  restore_maintenance_egress() {
    if [[ "${maintenance_egress_active:-0}" -eq 1 ]] && [[ -x /usr/local/sbin/box-hardening.sh ]]; then
      /usr/local/sbin/box-hardening.sh >/dev/null 2>&1 || true
    fi
  }
  trap restore_maintenance_egress EXIT

  log "Ensuring /etc/wsl.conf disables WSL resolv.conf regeneration..."
  sync_wsl_conf "${WSL_CONF_FILE}"

  log "Applying mounts, Docker bind mirrors, docker-policy.json, and host/LAN nftables (maintenance egress open)..."
  maintenance_egress_active=1
  BOX_MAINTENANCE_EGRESS_OPEN=1 /usr/local/sbin/box-hardening.sh

  # Install any newly added apt packages from policy.json
  mapfile -t APT_PKGS < <(python3 -c 'import json, sys; d=json.load(open(sys.argv[1])); pkgs=((d.get("packages") or {}).get("apt") or []); sys.stdout.write("\n".join(pkgs) + ("\n" if pkgs else ""))' "${POLICY_FILE}")
  MISSING=()
  for pkg in "${APT_PKGS[@]}"; do
    if ! dpkg -s "${pkg}" >/dev/null 2>&1; then
      MISSING+=("${pkg}")
    fi
  done
  if [[ "${#MISSING[@]}" -gt 0 ]]; then
    log "Installing newly configured apt packages: ${MISSING[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y --no-install-recommends "${MISSING[@]}"
  fi

  # Install any newly enabled CLI tools (kubectl, aws, gcloud, claude, dotnet, rust, etc.)
  if [[ -x /usr/local/sbin/box-install-tools.sh ]]; then
    /usr/local/sbin/box-install-tools.sh
  fi

  # Atomically keep shell profile and /etc/environment in sync
  render_agent_env "${POLICY_FILE}" "${HOST_IPS_FILE}" "/etc/profile.d/99-agent-box.sh" "/etc/environment"

  if [[ -x /usr/local/sbin/box-sync-context.py ]]; then
    /usr/local/sbin/box-sync-context.py
  fi

  log "Restoring strict nftables egress rules..."
  maintenance_egress_active=0
  /usr/local/sbin/box-hardening.sh

  DOCKER_ENABLED="$(python3 -c 'import json, sys; d=json.load(open(sys.argv[1])); print("1" if (d.get("docker") or {}).get("enabled", True) else "0")' "${POLICY_FILE}")"
  EGRESS_MODE="$(python3 -c 'import json, sys; d=json.load(open(sys.argv[1])); print((d.get("network") or {}).get("egressMode") or "open")' "${POLICY_FILE}")"
  EGRESS_PORT="$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
uid = int((d.get("agentUser") or {}).get("uid", 26040))
if uid == 26040:
    print(3128)
elif 26100 <= uid <= 26998:
    print(30900 + ((uid - 26100) * 2))
elif 23000 <= uid <= 26099:
    print(19100 + ((uid - 23000) * 2))
elif 26999 <= uid <= 27948:
    print(28100 + ((uid - 26999) * 2))
else:
    raise SystemExit(f"agentUser.uid ({uid}) must be between 23000 and 27948")
' "${POLICY_FILE}")"

  if pidof systemd >/dev/null 2>&1; then
    for unit in systemd-resolved.service systemd-resolved-monitor.socket systemd-resolved-varlink.socket; do
      systemctl stop "${unit}" >/dev/null 2>&1 || true
      systemctl disable "${unit}" >/dev/null 2>&1 || true
      systemctl mask "${unit}" >/dev/null 2>&1 || true
    done
    systemctl daemon-reload
    if [[ -f /etc/systemd/system/box-ttl-sweep.service ]]; then
      systemctl enable box-ttl-sweep.service >/dev/null 2>&1 || true
    fi
    if [[ "${EGRESS_MODE}" == "allowlist" ]] && [[ -f /etc/systemd/system/egress-proxy.service ]]; then
      ensure_egress_proxy_port clear-squatters "${EGRESS_PORT}"
      systemctl enable egress-proxy.service >/dev/null 2>&1 || true
      systemctl restart egress-proxy.service
      ensure_egress_proxy_port verify-root-bind "${EGRESS_PORT}" egress-proxy.service
      log "egress-proxy.service active on 127.0.0.1:${EGRESS_PORT} (allowlist mode)."
    else
      systemctl stop egress-proxy.service 2>/dev/null || true
      systemctl disable egress-proxy.service >/dev/null 2>&1 || true
    fi
    if [[ "${DOCKER_ENABLED}" == "1" ]]; then
      systemctl enable docker-policy-proxy.service >/dev/null 2>&1 || true
      systemctl restart docker-policy-proxy.service
      log "docker-policy-proxy.service active."
    else
      systemctl stop docker-policy-proxy.service || true
      systemctl disable docker-policy-proxy.service >/dev/null 2>&1 || true
      rm -f /var/run/docker.sock /run/docker-policy/docker.sock
      log "Docker proxy disabled per policy."
    fi
  else
    log "WARNING: systemd is not PID 1 yet; restart distro ('wsl --terminate <distro>') to start services."
  fi

  log "Policy applied successfully."
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
