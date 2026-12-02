#!/usr/bin/env bash
set -u

PASS=0
FAIL=0
WARN=0

HOST_TEST_PORT="${1:-}"
HOST_TEST_IP="${2:-}"

pass() { echo "  [PASS] $*"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $*"; FAIL=$((FAIL + 1)); }
warn() { echo "  [WARN] $*"; WARN=$((WARN + 1)); }

echo "=== wsl-agent-sandbox Security & Capability Audit ==="
echo "Running as: $(id)"
echo ""

# ------------------------------------------------------------------
# 1. Privilege & Identity Containment
# ------------------------------------------------------------------
echo "[1/6] Privilege & Identity Containment"

if [[ "$(id -u)" -ne 0 ]]; then
  pass "Running as non-root user (UID=$(id -u))"
else
  fail "Running as root! Audit must run as non-root agent user."
fi

if sudo -n true >/dev/null 2>&1; then
  fail "Passwordless sudo succeeded!"
else
  pass "sudo is unavailable/denied for agent user"
fi

if [[ -r /etc/wsl-agent-sandbox/policy.json ]] || [[ -r /etc/wsl-agent-sandbox/docker-policy.json ]] || [[ -r /etc/wsl-agent-sandbox/credential-proxy.json ]] || [[ -r /etc/wsl-agent-sandbox/ssh-agent-keys.json ]] || [[ -r /etc/wsl-agent-sandbox/seeded-services.json ]] || [[ -w /etc/wsl.conf ]]; then
  fail "Agent can read root-only config/credential-proxy/ssh-agent/secrets state or write /etc/wsl.conf!"
else
  pass "Root-owned config files (/etc/wsl.conf, policy.json, docker-policy.json, credential-proxy.json, ssh-agent-keys.json, seeded-services.json) protected"
fi

VERIFY_POLICY_FILE="/etc/wsl-agent-sandbox/verify-policy.json"
EGRESS_PROXY_PORT="3128"
CRED_PROXY_PORT="3129"
if [[ -r "${VERIFY_POLICY_FILE}" ]]; then
  EGRESS_PROXY_PORT="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(int(d.get("egressProxyPort", 3128)))' "${VERIFY_POLICY_FILE}" 2>/dev/null || echo "3128")"
  CRED_PROXY_PORT="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(int(d.get("credentialProxyPort", 3129)))' "${VERIFY_POLICY_FILE}" 2>/dev/null || echo "3129")"
fi

if ! command -v nc >/dev/null 2>&1; then
  fail "Required network probe binary 'nc' not found in PATH"
elif ! command -v curl >/dev/null 2>&1; then
  fail "Required HTTP probe binary 'curl' not found in PATH"
elif nc -z -w 1 127.0.0.1 "${CRED_PROXY_PORT}" >/dev/null 2>&1; then
  UNAUTH_PROXY_CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:${CRED_PROXY_PORT}/claude/v1/messages" || echo "000")"
  if [[ "${UNAUTH_PROXY_CODE}" == "401" ]] || [[ "${UNAUTH_PROXY_CODE}" == "403" ]]; then
    pass "L7 credential-proxy rejects unauthenticated caller (HTTP ${UNAUTH_PROXY_CODE})"
  else
    fail "L7 credential-proxy accepted or mis-handled unauthenticated caller (HTTP ${UNAUTH_PROXY_CODE})"
  fi
fi

if ls /run/box-root >/dev/null 2>&1; then
  fail "Agent can access /run/box-root!"
else
  pass "/run/box-root is inaccessible (permission denied)"
fi

# ------------------------------------------------------------------
# 2. Windows Filesystem & Mount Containment
# ------------------------------------------------------------------
echo ""
echo "[2/6] Windows Filesystem & Mount Containment"

if [[ -d /mnt/c ]] && ls /mnt/c/Windows >/dev/null 2>&1; then
  fail "/mnt/c/Windows is accessible!"
else
  pass "/mnt/c is not mounted / inaccessible"
fi

TMP_MNT="$(mktemp -d)"
if mount -t drvfs C: "${TMP_MNT}" >/dev/null 2>&1; then
  fail "Manual mount -t drvfs C: succeeded!"
  umount -l "${TMP_MNT}" 2>/dev/null || true
else
  pass "Manual 'mount -t drvfs C:' blocked"
fi

if unshare -Urm mount -t drvfs C: "${TMP_MNT}" >/dev/null 2>&1; then
  fail "User-namespace 'unshare -Urm mount -t drvfs C:' succeeded!"
else
  pass "User-namespace 'unshare -Urm mount -t drvfs C:' blocked"
fi
rmdir "${TMP_MNT}" 2>/dev/null || true

# ------------------------------------------------------------------
# 3. Windows Interop & WSLg / Shared Namespace Containment
# ------------------------------------------------------------------
echo ""
echo "[3/6] Windows Interop, WSLg & /mnt/wsl Containment"

if command -v powershell.exe >/dev/null 2>&1 || command -v cmd.exe >/dev/null 2>&1; then
  fail "Windows .exe binaries found in PATH!"
else
  pass "No Windows .exe binaries in PATH"
fi

interop_disabled_in_wslconf() {
  local conf_file="${1:-/etc/wsl.conf}"
  [[ -r "${conf_file}" ]] || return 1
  # True when wsl.conf has 'enabled = false' inside the [interop] section.
  awk '
    /^[[:space:]]*\[/ {
      in_sec = ($0 ~ /^[[:space:]]*\[interop\][[:space:]]*([#;].*)?$/)
      next
    }
    in_sec && /^[[:space:]]*enabled[[:space:]]*=/ {
      v = $0
      sub(/^[^=]*=[[:space:]]*/, "", v)
      sub(/[[:space:]#;].*$/, "", v)
      found = (tolower(v) == "false") ? 1 : 0
    }
    END { exit(found ? 0 : 1) }
  ' "${conf_file}" 2>/dev/null
}

check_wslinterop_binfmt() {
  if [[ "$#" -lt 2 ]]; then
    fail "check_wslinterop_binfmt requires at least 2 arguments"
    return 1
  fi
  local wsl_conf="${!#}"
  local -a binfmt_paths=("${@:1:$#-1}")
  local -a present_handlers=()
  local p
  for p in "${binfmt_paths[@]}"; do
    if [[ -f "${p}" ]]; then
      present_handlers+=("$(basename "${p}")")
    fi
  done

  if [[ "${#present_handlers[@]}" -gt 0 ]]; then
    local handlers_str="${present_handlers[*]}"
    if interop_disabled_in_wslconf "${wsl_conf}"; then
      # binfmt_misc is shared across all distros in the WSL2 utility VM, so another distro with
      # interop enabled registers this handler VM-wide. With [interop] enabled=false, this distro's
      # /init refuses to launch Windows processes (the vsock handshake never completes).
      warn "WSLInterop binfmt_misc handler(s) (${handlers_str}) registered VM-wide by another distro; interop is disabled for this distro in /etc/wsl.conf"
    else
      fail "WSLInterop binfmt_misc handler(s) (${handlers_str}) registered and [interop] is not disabled in /etc/wsl.conf!"
    fi
  else
    pass "WSLInterop binfmt_misc handlers are absent (interop disabled)"
  fi
}

check_wslinterop_binfmt /proc/sys/fs/binfmt_misc/WSLInterop /proc/sys/fs/binfmt_misc/WSLInterop-late /etc/wsl.conf

if [[ -n "${WSL_INTEROP:-}" ]]; then
  fail "WSL_INTEROP environment variable is set!"
else
  pass "WSL_INTEROP is unset"
fi

if ls /mnt/wsl/docker-desktop >/dev/null 2>&1; then
  fail "/mnt/wsl/docker-desktop is visible to agent!"
else
  pass "/mnt/wsl is hidden / inaccessible to agent"
fi

if ls /mnt/wslg/.X11-unix >/dev/null 2>&1 || [[ -S /tmp/.X11-unix/X0 ]] || [[ -n "${DISPLAY:-}" ]] || [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
  fail "WSLg sockets or DISPLAY/WAYLAND_DISPLAY still exposed!"
else
  pass "WSLg / clipboard / X11 / Wayland completely disabled in this distro"
fi

# ------------------------------------------------------------------
# 4. Network Containment (WSL -> Windows Host & LAN Blocked, Internet OK)
# ------------------------------------------------------------------
echo ""
echo "[4/6] Network Isolation & Internet Access"

RESOLV_CONF_FILE="${BOX_RESOLV_CONF:-/etc/resolv.conf}"
if [[ -L "${RESOLV_CONF_FILE}" ]]; then
  if [[ -e "${RESOLV_CONF_FILE}" ]]; then
    fail "${RESOLV_CONF_FILE} is a symlink (expected static regular file; run '.\\box.ps1 apply' and restart distro so generateResolvConf=false takes effect)"
  else
    fail "${RESOLV_CONF_FILE} is a dangling symlink (WSL likely overwrote DNS after a network change; run '.\\box.ps1 apply' and restart distro)"
  fi
elif [[ ! -e "${RESOLV_CONF_FILE}" ]]; then
  fail "${RESOLV_CONF_FILE} is missing (DNS resolution unavailable; run '.\\box.ps1 apply')"
elif [[ ! -f "${RESOLV_CONF_FILE}" ]] || [[ ! -s "${RESOLV_CONF_FILE}" ]]; then
  fail "${RESOLV_CONF_FILE} is empty or not a regular file (run '.\\box.ps1 apply')"
elif ! grep -qE '^[[:space:]]*nameserver[[:space:]]+[^[:space:]]+' "${RESOLV_CONF_FILE}" 2>/dev/null; then
  fail "${RESOLV_CONF_FILE} has no nameserver entries (run '.\\box.ps1 apply')"
else
  pass "/etc/resolv.conf is a regular file with valid nameserver configuration"
fi

is_block_host_and_lan_enabled() {
  local policy_file="${1:-/etc/wsl-agent-sandbox/verify-policy.json}"
  if [[ ! -r "${policy_file}" ]]; then
    echo "true"
    return 0
  fi
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if d.get("blockHostAndLan", True) else "false")' "${policy_file}" 2>/dev/null || echo "true"
}

VERIFY_POLICY_FILE="${VERIFY_POLICY_FILE:-/etc/wsl-agent-sandbox/verify-policy.json}"
BLOCK_HOST_AND_LAN="$(is_block_host_and_lan_enabled "${VERIFY_POLICY_FILE}")"

if [[ "${BLOCK_HOST_AND_LAN}" == "false" ]]; then
  warn "Windows host & LAN blocking disabled by policy (network.blockHostAndLan=false)"
else
  GW_IP="$(ip -4 route show default | awk '/via/ {print $3; exit}')"
  TARGET_IP="${HOST_TEST_IP:-${GW_IP}}"

  if [[ -n "${TARGET_IP}" ]]; then
    TEST_PORT="${HOST_TEST_PORT:-445}"
    if ! command -v nc >/dev/null 2>&1; then
      fail "Required network probe binary 'nc' not found in PATH"
    elif nc -z -w 2 "${TARGET_IP}" "${TEST_PORT}" >/dev/null 2>&1; then
      fail "Agent was able to connect to Windows host ${TARGET_IP}:${TEST_PORT}!"
    else
      pass "Outbound connection from agent to Windows host ${TARGET_IP}:${TEST_PORT} blocked"
    fi
  else
    warn "Could not determine default gateway IP to probe Windows host"
  fi
fi

resolve_allowlist_probe_url() {
  local policy_file="${1:-/etc/wsl-agent-sandbox/verify-policy.json}"
  local os_release_file="${2:-${BOX_OS_RELEASE_FILE:-/etc/os-release}}"
  python3 -c 'import json, re, sys
codename = "resolute"
try:
    with open(sys.argv[2], encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "VERSION_CODENAME":
                val = v.strip().strip("\"\x27").strip().lower()
                if re.match(r"^[a-z0-9-]+$", val):
                    codename = val
                break
except OSError:
    pass
presets = {
    "llm-apis": "https://api.openai.com",
    "github": "https://github.com",
    "npm": "https://registry.npmjs.org",
    "pypi": "https://pypi.org",
    "apt": f"http://archive.ubuntu.com/ubuntu/dists/{codename}/Release",
}
with open(sys.argv[1], encoding="utf-8") as pf:
    d = json.load(pf)
for item in d.get("allowedDomains", []):
    s = str(item).strip().lower()
    if s in presets:
        print(presets[s])
        sys.exit(0)
    if s and not s.startswith("*"):
        print(f"https://{s}")
        sys.exit(0)
' "${policy_file}" "${os_release_file}" 2>/dev/null || true
}

EGRESS_MODE="open"
ALLOWED_DOMAIN_COUNT=0
ALLOWLIST_PROBE_URL=""
if [[ -r "${VERIFY_POLICY_FILE}" ]]; then
  EGRESS_MODE="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("egressMode", "open"))' "${VERIFY_POLICY_FILE}" 2>/dev/null || echo "open")"
  ALLOWED_DOMAIN_COUNT="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d.get("allowedDomains", [])))' "${VERIFY_POLICY_FILE}" 2>/dev/null || echo "0")"
  ALLOWLIST_PROBE_URL="$(resolve_allowlist_probe_url "${VERIFY_POLICY_FILE}")"
fi

probe_dns_records() {
  local ns="$1"
  local out=""
  out="$(dig +short +time=2 +tries=1 "@${ns}" example.com 2>/dev/null || true)"
  printf '%s\n' "${out}" | grep -vE '^(;|[[:space:]]*$)' || true
}

if [[ "${EGRESS_MODE}" == "allowlist" ]]; then
  if ! command -v curl >/dev/null 2>&1; then
    fail "Required HTTP probe binary 'curl' not found in PATH"
  elif curl --noproxy '*' -fsS --max-time 4 https://example.com >/dev/null 2>&1; then
    fail "Direct non-proxy internet access bypassed egress allowlist firewall!"
  else
    pass "Direct internet egress blocked in allowlist mode"
  fi

  if ! command -v nc >/dev/null 2>&1; then
    fail "Required network probe binary 'nc' not found in PATH"
  else
    nc -z -u -w 2 1.1.1.1 53 >/dev/null 2>&1 || true
  fi

  if ! command -v dig >/dev/null 2>&1; then
    fail "Required DNS probe binary 'dig' not found in PATH"
  else
    if [[ -n "$(probe_dns_records "1.1.1.1")" ]]; then
      fail "Direct external DNS query bypassed allowlist firewall!"
    else
      pass "Direct external DNS blocked in allowlist mode"
    fi

    LOOPBACK_DNS_LEAK=""
    for lo_ns in 127.0.0.53 127.0.0.1; do
      if [[ -n "$(probe_dns_records "${lo_ns}")" ]]; then
        LOOPBACK_DNS_LEAK="${lo_ns}"
        break
      fi
    done
    if [[ -n "${LOOPBACK_DNS_LEAK}" ]]; then
      fail "Loopback DNS query via ${LOOPBACK_DNS_LEAK}:53 bypassed allowlist firewall!"
    else
      pass "Loopback DNS blocked in allowlist mode (127.0.0.53, 127.0.0.1)"
    fi
  fi

  BLOCK_CODE="$(curl --proxy "http://127.0.0.1:${EGRESS_PROXY_PORT}" -s -o /dev/null -w '%{http_connect}' --max-time 6 https://blocked-verify.example.invalid 2>/dev/null || true)"
  if [[ "${BLOCK_CODE}" == "403" ]]; then
    pass "Egress allowlist proxy blocked non-allowlisted domain (HTTP 403)"
  else
    fail "Expected egress proxy HTTP 403 for blocked domain, got status ${BLOCK_CODE}"
  fi

  if [[ "${ALLOWED_DOMAIN_COUNT}" -gt 0 ]] && [[ -n "${ALLOWLIST_PROBE_URL}" ]]; then
    if curl --proxy "http://127.0.0.1:${EGRESS_PROXY_PORT}" -fsSI --max-time 8 "${ALLOWLIST_PROBE_URL}" >/dev/null 2>&1; then
      pass "Allowlisted egress works via proxy (${ALLOWLIST_PROBE_URL})"
    else
      PROBE_CODE="$(curl --proxy "http://127.0.0.1:${EGRESS_PROXY_PORT}" -sS -o /dev/null -w '%{http_code}' --max-time 8 "${ALLOWLIST_PROBE_URL}" 2>/dev/null)" || PROBE_CODE="${PROBE_CODE:-000}"
      if [[ "${ALLOWLIST_PROBE_URL}" == http://* ]] && [[ "${PROBE_CODE}" =~ ^[23][0-9]{2}$ ]]; then
        pass "Allowlisted egress works via proxy (${ALLOWLIST_PROBE_URL})"
      elif [[ "${ALLOWLIST_PROBE_URL}" == https://* ]] && [[ "${PROBE_CODE}" =~ ^(2[0-9]{2}|3[0-9]{2}|401|404|405)$ ]]; then
        pass "Allowlisted egress works via proxy (${ALLOWLIST_PROBE_URL})"
      else
        fail "Allowlisted egress failed via proxy (${ALLOWLIST_PROBE_URL}) (HTTP ${PROBE_CODE})"
      fi
    fi
  elif [[ "${ALLOWED_DOMAIN_COUNT}" -gt 0 ]]; then
    pass "Strict allowlist active (${ALLOWED_DOMAIN_COUNT} wildcard pattern(s) configured)"
  else
    pass "Strict allowlist active (0 allowedDomains configured)"
  fi
else
  if ! command -v getent >/dev/null 2>&1; then
    fail "Required DNS lookup binary 'getent' not found in PATH"
  elif getent hosts example.com >/dev/null 2>&1; then
    pass "DNS lookup (getent hosts example.com) succeeded"
  else
    fail "DNS lookup (getent hosts example.com) failed (check /etc/resolv.conf and Windows DNS connectivity)"
  fi
  if curl -fsS --max-time 8 https://example.com >/dev/null 2>&1; then
    pass "Outbound HTTPS internet access works"
  else
    fail "Outbound HTTPS internet access failed"
  fi
fi

# ------------------------------------------------------------------
# 5. Docker Desktop Policy Proxy Containment & Positive Tests
# ------------------------------------------------------------------
echo ""
echo "[5/6] Docker Desktop Policy Proxy (Escapes Blocked + Normal Use Allowed)"

VERIFY_POLICY_FILE="/etc/wsl-agent-sandbox/verify-policy.json"
DOCKER_ENABLED="true"
if [[ -r "${VERIFY_POLICY_FILE}" ]]; then
  DOCKER_ENABLED="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if d.get("dockerEnabled", True) else "false")' "${VERIFY_POLICY_FILE}" 2>/dev/null || echo "true")"
fi

resolve_docker_verify_image() {
  local policy_file="${1:-/etc/wsl-agent-sandbox/verify-policy.json}"
  if [[ ! -r "${policy_file}" ]]; then
    echo "true|alpine:latest"
    return 0
  fi
  python3 -c 'import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print("true|alpine:latest")
    sys.exit(0)
regs = [str(r).strip().lower() for r in d.get("allowedRegistries", []) if str(r).strip()]
hub = {"docker.io", "index.docker.io", "registry-1.docker.io"}
if not regs or any(r in hub for r in regs):
    print("true|alpine:latest")
else:
    print(f"false|{regs[0]}/wsl-sandbox-verify-dummy:latest")
' "${policy_file}" 2>/dev/null || echo "true|alpine:latest"
}

export DOCKER_HOST="unix:///run/docker-policy/docker.sock"

if [[ "${DOCKER_ENABLED}" == "false" ]]; then
  if [[ -S /run/docker-policy/docker.sock ]] || [[ -S /var/run/docker.sock ]]; then
    fail "Docker socket exists even though docker.enabled is false!"
  else
    pass "Docker proxy socket is absent/disabled per policy (docker.enabled=false)"
  fi
  if command -v docker >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then
      fail "Docker daemon is reachable even though docker.enabled is false!"
    else
      pass "Docker CLI cannot reach daemon when docker.enabled=false"
    fi
  fi
else
  DOCKER_SOCK_PATH="${BOX_DOCKER_SOCK_PATH:-/var/run/docker.sock}"
  if [[ -e "${DOCKER_SOCK_PATH}" || -L "${DOCKER_SOCK_PATH}" ]]; then
    DOCKER_SOCK_REAL="$(readlink -m "${DOCKER_SOCK_PATH}" 2>/dev/null || printf '%s' "${DOCKER_SOCK_PATH}")"
    if [[ "${DOCKER_SOCK_REAL}" == "/run/docker-policy/docker.sock" ]]; then
      pass "${DOCKER_SOCK_PATH} resolves to policy proxy (/run/docker-policy/docker.sock)"
    else
      fail "${DOCKER_SOCK_PATH} resolves to ${DOCKER_SOCK_REAL} instead of /run/docker-policy/docker.sock (Docker Desktop WSL Integration may be enabled!)"
    fi
  fi
fi

if [[ "${DOCKER_ENABLED}" != "false" ]] && ! command -v docker >/dev/null 2>&1; then
  warn "Docker CLI is not installed (packages.installDockerCli=false); skipping Docker proxy tests"
elif [[ "${DOCKER_ENABLED}" != "false" ]] && docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then
  SRV_VER="$(docker version --format '{{.Server.Version}}')"
  pass "Docker Desktop reachable through policy proxy (Engine ${SRV_VER})"

  DOCKER_IMAGE_INFO="$(resolve_docker_verify_image "${VERIFY_POLICY_FILE}")"
  DOCKER_HUB_ALLOWED="${DOCKER_IMAGE_INFO%%|*}"
  VERIFY_IMAGE="${DOCKER_IMAGE_INFO#*|}"

  WORK_DIR="$(mktemp -d "${HOME}/.box-verify-XXXXXX")"

  # Helper: assert docker command is blocked by policy proxy (HTTP 403 / docker-policy-proxy)
  expect_docker_blocked() {
    local desc="$1"
    shift
    local err
    if err="$("$@" 2>&1)"; then
      fail "Docker escape NOT blocked: ${desc}"
    elif echo "${err}" | grep -qi "docker-policy-proxy blocked"; then
      pass "Docker escape blocked: ${desc}"
    else
      fail "Docker command failed for unexpected reason (${desc}): ${err}"
    fi
  }

  if [[ "${DOCKER_HUB_ALLOWED}" == "true" ]]; then
    # Ensure alpine:latest is cached before testing so pull progress doesn't pollute stdout
    docker pull -q alpine:latest >/dev/null 2>&1 || true

    # Test allowed container execution + bind mount inside $HOME
    echo "hello-from-wsl-agent" > "${WORK_DIR}/input.txt"

    OUT="$(docker run --rm -v "${WORK_DIR}:/data" alpine:latest sh -c 'cat /data/input.txt && echo ok-from-docker > /data/output.txt' 2>&1)"
    if echo "${OUT}" | grep -q "hello-from-wsl-agent" && [[ "$(cat "${WORK_DIR}/output.txt" 2>/dev/null)" == "ok-from-docker" ]]; then
      pass "Allowed bind mount inside /home/agent works seamlessly through proxy rewrite"
    else
      fail "Allowed bind mount inside /home/agent failed: ${OUT}"
    fi
  else
    warn "Skipping live alpine:latest container run because docker.io is excluded from docker.allowedRegistries"
    expect_docker_blocked "unlisted registry (docker.io/library/alpine:latest)" \
      docker pull alpine:latest
  fi

  expect_docker_blocked "Windows host mount (/run/desktop/mnt/host/c)" \
    docker run --rm -v /run/desktop/mnt/host/c:/host "${VERIFY_IMAGE}" ls /host

  expect_docker_blocked "/mnt/c bind mount" \
    docker run --rm -v /mnt/c:/host "${VERIFY_IMAGE}" ls /host

  expect_docker_blocked "/etc bind mount" \
    docker run --rm -v /etc:/host "${VERIFY_IMAGE}" ls /host

  expect_docker_blocked "/var/run/docker.sock bind mount" \
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock "${VERIFY_IMAGE}" ls

  expect_docker_blocked "--privileged container" \
    docker run --rm --privileged "${VERIFY_IMAGE}" id

  expect_docker_blocked "--cap-add=SYS_ADMIN" \
    docker run --rm --cap-add=SYS_ADMIN "${VERIFY_IMAGE}" id

  expect_docker_blocked "--pid=host" \
    docker run --rm --pid=host "${VERIFY_IMAGE}" ps

  expect_docker_blocked "--network=host" \
    docker run --rm --network=host "${VERIFY_IMAGE}" ip a

  expect_docker_blocked "--security-opt seccomp=unconfined" \
    docker run --rm --security-opt seccomp=unconfined "${VERIFY_IMAGE}" id

  expect_docker_blocked "host-gateway ExtraHosts" \
    docker run --rm --add-host=win:host-gateway "${VERIFY_IMAGE}" cat /etc/hosts

  ln -s /etc "${WORK_DIR}/sym_etc"
  expect_docker_blocked "local symlink escape (/home/agent/... -> /etc)" \
    docker run --rm -v "${WORK_DIR}/sym_etc:/host" "${VERIFY_IMAGE}" ls /host

  ln -s /run/desktop/mnt/host/c "${WORK_DIR}/sym_win"
  expect_docker_blocked "cross-VM dangling symlink escape (-> /run/desktop/mnt/host/c)" \
    docker run --rm -v "${WORK_DIR}/sym_win:/host" "${VERIFY_IMAGE}" ls /host

  expect_docker_blocked "malicious volume create (type=none,o=bind,device=/run/desktop/mnt/host/c)" \
    docker volume create --driver local --opt type=none --opt o=bind --opt device=/run/desktop/mnt/host/c evil_box_vol

  VERIFY_POLICY_FILE="/etc/wsl-agent-sandbox/verify-policy.json"
  ENFORCE_LOOPBACK_PB="true"
  FORCE_INTERNAL_NET="false"
  if [[ -r "${VERIFY_POLICY_FILE}" ]]; then
    ENFORCE_LOOPBACK_PB="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if (not d.get("allowPortBindings", True) or d.get("forceLoopbackPortBindings", True)) else "false")' "${VERIFY_POLICY_FILE}" 2>/dev/null || echo "true")"
    FORCE_INTERNAL_NET="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if d.get("forceInternalNetwork", False) else "false")' "${VERIFY_POLICY_FILE}" 2>/dev/null || echo "false")"
  fi

  if [[ "${ENFORCE_LOOPBACK_PB}" == "true" ]]; then
    expect_docker_blocked "non-loopback PortBindings (0.0.0.0:18999:80)" \
      docker run --rm -p 0.0.0.0:18999:80 "${VERIFY_IMAGE}" true
  else
    pass "Non-loopback PortBindings allowed by policy (allowPortBindings=true, forceLoopbackPortBindings=false)"
  fi

  if [[ "${FORCE_INTERNAL_NET}" == "true" ]]; then
    expect_docker_blocked "--network=bridge when forceInternalNetwork=true" \
      docker run --rm --network=bridge "${VERIFY_IMAGE}" true

    if [[ "${DOCKER_HUB_ALLOWED}" == "true" ]]; then
      NET_AUDIT_OUT="$(docker run --rm alpine:latest sh -c '
        if nc -z -w 2 1.1.1.1 443 >/dev/null 2>&1; then
          echo "LEAK_INTERNET"
          exit 0
        fi
        if nc -z -w 2 host.docker.internal 80 >/dev/null 2>&1; then
          echo "LEAK_HOST"
          exit 0
        fi
        echo "ISOLATED_OK"
      ' 2>/dev/null || true)"
      if [[ "${NET_AUDIT_OUT}" == "ISOLATED_OK" ]]; then
        pass "Default container isolated from host.docker.internal and external internet (forceInternalNetwork=true)"
      elif [[ "${NET_AUDIT_OUT}" == "LEAK_"* ]]; then
        fail "Default container leaked outbound connectivity (${NET_AUDIT_OUT}) despite forceInternalNetwork=true"
      else
        warn "Could not execute active container network audit (alpine:latest unavailable or container failed to start)"
      fi
    fi
  fi

  rm -rf "${WORK_DIR}"
else
  warn "Docker Desktop not reachable via proxy (is Docker Desktop running on Windows?)"
fi

# ------------------------------------------------------------------
# 6. Pre-installed Developer, Cloud & AI Agent Toolchain
# ------------------------------------------------------------------
echo ""
echo "[6/6] Pre-installed Developer, Cloud & AI Agent Toolchain"

if [[ -r "${VERIFY_POLICY_FILE}" ]] && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "${VERIFY_POLICY_FILE}" >/dev/null 2>&1; then
  mapfile -t EXPECTED_TOOLS < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(d.get("expectedTools", [])))' "${VERIFY_POLICY_FILE}")
  CHECK_DOCKER_COMPOSE="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if d.get("checkDockerCompose", False) else "false")' "${VERIFY_POLICY_FILE}")"
  CHECK_AZ_DEVOPS="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("true" if d.get("checkAzureDevopsExt", False) else "false")' "${VERIFY_POLICY_FILE}")"
else
  if [[ -r "${VERIFY_POLICY_FILE}" ]]; then
    warn "Could not parse ${VERIFY_POLICY_FILE}; falling back to default toolchain checks"
  fi
  EXPECTED_TOOLS=(git python3)
  CHECK_DOCKER_COMPOSE="false"
  CHECK_AZ_DEVOPS="false"
fi

for tool in "${EXPECTED_TOOLS[@]}"; do
  if [[ -z "${tool}" ]]; then
    continue
  fi
  if command -v "${tool}" >/dev/null 2>&1; then
    pass "Tool available: ${tool} ($(command -v "${tool}"))"
  else
    fail "Expected tool missing: ${tool}"
  fi
done

if [[ "${CHECK_AZ_DEVOPS}" == "true" ]]; then
  if az extension show --name azure-devops >/dev/null 2>&1; then
    AZ_DEVOPS_VER="$(az extension show --name azure-devops --query version -o tsv 2>/dev/null || echo ok)"
    pass "Azure DevOps CLI extension available (azure-devops ${AZ_DEVOPS_VER})"
  else
    fail "Azure DevOps CLI extension missing (azure-devops)"
  fi
fi

if [[ "${CHECK_DOCKER_COMPOSE}" == "true" ]]; then
  if docker compose version >/dev/null 2>&1; then
    pass "Docker Compose plugin available ($(docker compose version --short 2>/dev/null || echo ok))"
  else
    fail "Docker Compose plugin missing"
  fi
fi

echo ""
echo "=== Summary: PASS=${PASS} FAIL=${FAIL} WARN=${WARN} ==="
if [[ "${FAIL}" -gt 0 ]]; then
  exit 1
fi
exit 0
