#!/usr/bin/env bash
set -euo pipefail

POLICY_FILE="/etc/wsl-agent-sandbox/policy.json"
HOST_IPS_FILE="/etc/wsl-agent-sandbox/host_ips.txt"
DOCKER_POLICY_FILE="/etc/wsl-agent-sandbox/docker-policy.json"
VERIFY_POLICY_FILE="/etc/wsl-agent-sandbox/verify-policy.json"
NFT_CONF_FILE="/etc/wsl-agent-sandbox/nftables.conf"
BOX_ROOT="/run/box-root"
PRIVATE_WSL_MNT="${BOX_ROOT}/mnt-wsl"

DRY_RUN_NFT=0
FIREWALL_ONLY=0
if [[ "${1:-}" == "--dry-run-nft" ]]; then
  if [[ "$#" -ne 4 ]]; then
    echo "[box-hardening] ERROR: --dry-run-nft requires <policy_file> <host_ips_file> <nft_conf_file>" >&2
    exit 2
  fi
  DRY_RUN_NFT=1
  POLICY_FILE="$2"
  HOST_IPS_FILE="$3"
  NFT_CONF_FILE="$4"
elif [[ "${1:-}" == "--firewall-only" ]]; then
  if [[ "$#" -ne 1 ]]; then
    echo "[box-hardening] ERROR: --firewall-only takes no additional arguments" >&2
    exit 2
  fi
  FIREWALL_ONLY=1
elif [[ "$#" -ne 0 ]]; then
  echo "[box-hardening] ERROR: unknown argument: $1" >&2
  exit 2
fi

log() {
  echo "[box-hardening] $*"
}

if [[ ! -f "${POLICY_FILE}" ]]; then
  log "ERROR: ${POLICY_FILE} not found; skipping hardening."
  exit 1
fi

if [[ "${DRY_RUN_NFT}" -eq 0 && "${FIREWALL_ONLY}" -eq 0 ]]; then
# 1. Isolate /mnt/wsl and /mnt/wslg per-distro without propagating unmounts to other distros.
mkdir -p "${BOX_ROOT}"
chmod 0700 "${BOX_ROOT}"
chown root:root "${BOX_ROOT}"

if ! mountpoint -q "${PRIVATE_WSL_MNT}"; then
  if mountpoint -q /mnt/wsl; then
    mkdir -p "${PRIVATE_WSL_MNT}"
    # Use --rbind so ALL pre-existing submounts under /mnt/wsl (e.g. Docker Desktop sockets)
    # are preserved inside /run/box-root/mnt-wsl!
    mount --rbind /mnt/wsl "${PRIVATE_WSL_MNT}"
    # Detach /mnt/wsl from shared peer group BEFORE unmounting so we NEVER
    # propagate the unmount to docker-desktop or other WSL distros!
    mount --make-rprivate /mnt/wsl
    umount -l /mnt/wsl || true
    chmod 000 /mnt/wsl || true
    log "Moved /mnt/wsl to root-only ${PRIVATE_WSL_MNT} (--rbind) and hid /mnt/wsl."
  else
    log "Note: /mnt/wsl is not mounted (already isolated or unavailable)."
  fi
fi

# Unmount any legacy /etc/resolv.conf bind mount so box-hardening can own /etc/resolv.conf as a regular file.
if mountpoint -q /etc/resolv.conf 2>/dev/null; then
  mount --make-rprivate /etc/resolv.conf 2>/dev/null || true
  umount -l /etc/resolv.conf 2>/dev/null || umount /etc/resolv.conf 2>/dev/null || true
fi

# Unmount WSLg (GUI / shared clipboard / PulseAudio) strictly inside this distro's mount namespace.
if mountpoint -q /mnt/wslg/distro 2>/dev/null; then
  mount --make-rprivate /mnt/wslg/distro || true
  umount -l /mnt/wslg/distro || true
fi
if mountpoint -q /mnt/wslg 2>/dev/null; then
  mount --make-rprivate /mnt/wslg || true
  umount -l /mnt/wslg || true
fi
if [[ -d /mnt/wslg ]]; then
  chmod 000 /mnt/wslg || true
fi
if mountpoint -q /tmp/.X11-unix 2>/dev/null; then
  mount --make-rprivate /tmp/.X11-unix || true
  umount -l /tmp/.X11-unix || true
fi
rm -rf /tmp/.X11-unix 2>/dev/null || true

# Safety sweep: ensure no Windows drive letters remain mounted under /mnt/[a-z].
for d in /mnt/[a-z]; do
  if [[ -d "$d" ]] && mountpoint -q "$d"; then
    log "Unmounting unexpected drive mount $d"
    mount --make-rprivate "$d" || true
    umount -l "$d" || true
  fi
done
fi

enforce_sudo_hardening() {
  local -A seen=()
  local -a targets=()
  local candidate resolved

  if [[ -L /usr/bin/sudo ]]; then
    dpkg-statoverride --remove /usr/bin/sudo >/dev/null 2>&1 || true
  fi

  for candidate in \
    "$(readlink -f /usr/bin/sudo 2>/dev/null || true)" \
    /usr/bin/sudo \
    /usr/bin/sudo.ws \
    /usr/lib/cargo/bin/sudo \
    $(update-alternatives --list sudo 2>/dev/null || true)
  do
    [[ -n "${candidate}" && -e "${candidate}" ]] || continue
    resolved="$(readlink -f "${candidate}" 2>/dev/null || printf '%s' "${candidate}")"
    if [[ -f "${resolved}" && ! -L "${resolved}" && -z "${seen[${resolved}]:-}" ]]; then
      seen["${resolved}"]=1
      targets+=("${resolved}")
    fi
  done

  local desired current target
  for target in "${targets[@]}"; do
    desired="root sudo 750 ${target}"
    current="$(dpkg-statoverride --list "${target}" 2>/dev/null || true)"
    if [[ "${current}" != "${desired}" ]]; then
      if [[ -n "${current}" ]]; then
        dpkg-statoverride --remove "${target}" >/dev/null 2>&1 || true
      fi
      dpkg-statoverride --update --add root sudo 0750 "${target}" >/dev/null 2>&1 || true
    fi
    chown root:sudo "${target}" 2>/dev/null || true
    chmod 0750 "${target}" 2>/dev/null || true
  done
}

if [[ "${DRY_RUN_NFT}" -eq 0 && "${FIREWALL_ONLY}" -eq 0 ]]; then
  enforce_sudo_hardening
fi

# 2. Parse policy.json with Python 3 to apply shared folders, Docker bind mirrors,
#    docker-policy.json, and per-UID nftables rules atomically.
BOX_DRY_RUN_NFT="${DRY_RUN_NFT}" BOX_FIREWALL_ONLY="${FIREWALL_ONLY}" python3 - "${POLICY_FILE}" "${HOST_IPS_FILE}" "${DOCKER_POLICY_FILE}" "${NFT_CONF_FILE}" "${PRIVATE_WSL_MNT}" "${VERIFY_POLICY_FILE}" <<'PYEOF'
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile

policy_file, host_ips_file, docker_policy_file, nft_conf_file, private_wsl_mnt, verify_policy_file = sys.argv[1:7]
dry_run_nft = os.environ.get("BOX_DRY_RUN_NFT") == "1"
firewall_only = os.environ.get("BOX_FIREWALL_ONLY") == "1"
maintenance_egress_open = os.environ.get("BOX_MAINTENANCE_EGRESS_OPEN") == "1"
resolv_conf_path = os.environ.get("BOX_RESOLV_CONF", "/etc/resolv.conf")

with open(policy_file, "r", encoding="utf-8") as f:
    policy = json.load(f)

def deterministic_proxy_ports(uid):
    uid = int(uid)
    if uid == 26040:
        return 3128, 3129
    if 26100 <= uid <= 26998:
        egress = 30900 + (uid - 26100) * 2
    elif 23000 <= uid <= 26099:
        egress = 19100 + (uid - 23000) * 2
    elif 26999 <= uid <= 27948:
        egress = 28100 + (uid - 26999) * 2
    else:
        raise ValueError(f"agentUser.uid ({uid}) must be between 23000 and 27948")
    return egress, egress + 1

def verify_agent_identity(name, uid, gid, lookup_fn=None):
    """Fail closed if provisioned Linux user name/UID/GID diverges from policy.json."""
    if lookup_fn is None:
        import pwd

        lookup_fn = pwd.getpwnam
    try:
        pw = lookup_fn(name)
    except KeyError:
        print(
            f"[box-hardening] ERROR: provisioned user '{name}' does not exist in distro; "
            "run '.\\box.ps1 reset -Full' after changing agentUser.",
            file=sys.stderr,
        )
        sys.exit(1)
    if pw.pw_uid != uid or pw.pw_gid != gid:
        print(
            f"[box-hardening] ERROR: policy agentUser ({name} uid={uid} gid={gid}) does not match "
            f"provisioned Linux user (uid={pw.pw_uid} gid={pw.pw_gid}). "
            "Run '.\\box.ps1 reset -Full' to reprovision with the new agentUser.",
            file=sys.stderr,
        )
        sys.exit(1)

distro = policy["distroName"]
agent_name = policy["agentUser"]["name"]
agent_uid = int(policy["agentUser"]["uid"])
agent_gid = int(policy["agentUser"]["gid"])
agent_home = f"/home/{agent_name}"
if not dry_run_nft:
    verify_agent_identity(agent_name, agent_uid, agent_gid)

def run(cmd, check=True, pass_fds=()):
    return subprocess.run(cmd, check=check, text=True, capture_output=True, pass_fds=pass_fds)

def is_mountpoint(path):
    return subprocess.run(["mountpoint", "-q", path]).returncode == 0

bind_mappings = []
docker_cfg = policy.get("docker", {})

_RESOLV_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)
_RESOLV_SIMPLE_OPTIONS = frozenset({
    "edns0",
    "single-request",
    "single-request-reopen",
    "use-vc",
    "trust-ad",
    "rotate",
})
_RESOLV_INT_OPTIONS = {
    "ndots": (1, 15),
    "timeout": (1, 30),
    "attempts": (1, 5),
}

def _is_valid_resolv_option(tok):
    low = (tok or "").strip().lower()
    if not low:
        return False
    if low in _RESOLV_SIMPLE_OPTIONS:
        return True
    if ":" in low:
        k, v = low.split(":", 1)
        if k in _RESOLV_INT_OPTIONS and v.isdigit():
            lo, hi = _RESOLV_INT_OPTIONS[k]
            return lo <= int(v) <= hi
    return False

def parse_resolv_directives_text(text):
    """Extract validated nameserver IPs, search domains, and safe options from resolv.conf text."""
    nameservers, seen_ns = [], set()
    search, seen_search = [], set()
    options, seen_opts = [], set()
    search_total_len = 0
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        key = parts[0].lower()
        if key == "nameserver" and len(parts) >= 2:
            addr = parts[1].split("%")[0]
            try:
                ip_str = str(ipaddress.ip_address(addr))
            except ValueError:
                continue
            if ip_str not in seen_ns:
                seen_ns.add(ip_str)
                nameservers.append(ip_str)
        elif key in ("search", "domain") and len(parts) >= 2:
            tokens = parts[1:2] if key == "domain" else parts[1:]
            for dom in tokens:
                dom_clean = dom.strip()
                dom_key = dom_clean.rstrip(".").lower()
                if (
                    dom_key
                    and len(dom_clean) <= 253
                    and _RESOLV_DOMAIN_RE.match(dom_clean)
                    and dom_key not in seen_search
                    and len(search) < 6
                    and search_total_len + len(dom_clean) + 1 <= 255
                ):
                    seen_search.add(dom_key)
                    search.append(dom_clean)
                    search_total_len += len(dom_clean) + 1
        elif key == "options" and len(parts) >= 2:
            for opt in parts[1:]:
                opt_low = opt.strip().lower()
                if _is_valid_resolv_option(opt_low) and opt_low not in seen_opts:
                    seen_opts.add(opt_low)
                    options.append(opt_low)
    return {"nameservers": nameservers, "search": search, "options": options}

def parse_resolv_nameservers_text(text):
    """Extract unique valid nameserver IPs from resolv.conf text preserving order."""
    return parse_resolv_directives_text(text)["nameservers"]

def _read_regular_resolv_directives(path):
    if not path or os.path.islink(path) or not os.path.isfile(path):
        return {"nameservers": [], "search": [], "options": []}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return parse_resolv_directives_text(f.read())
    except OSError:
        return {"nameservers": [], "search": [], "options": []}

def _read_regular_resolv_nameservers(path):
    return _read_regular_resolv_directives(path)["nameservers"]

def build_resolv_conf_content(private_resolv_path, target_resolv_path, has_loopback0=False):
    """Build static regular /etc/resolv.conf content resilient to host network & VPN changes."""
    _ = has_loopback0  # Preserved for caller compatibility; dnsTunneling=false in mirrored mode uses explicit nameservers.
    private_dir = _read_regular_resolv_directives(private_resolv_path)
    source = private_dir if private_dir["nameservers"] else _read_regular_resolv_directives(target_resolv_path)
    ns_list = source["nameservers"]
    if "10.255.255.254" in ns_list or not ns_list:
        chosen = ["10.255.255.254"]
    else:
        chosen = ns_list
    lines = ["# Managed by wsl-agent-sandbox (box-hardening.sh)"]
    lines.extend(f"nameserver {ip}" for ip in chosen)
    if source["search"]:
        lines.append("search " + " ".join(source["search"]))
    if source["options"]:
        lines.append("options " + " ".join(source["options"]))
    return "\n".join(lines) + "\n"

def sync_resolv_conf(target_path, private_resolv_path, has_loopback0=False, chattr_bin="chattr"):
    """Ensure target_path (/etc/resolv.conf) is a root-owned 0644 regular file (not symlink/bind)."""
    desired = build_resolv_conf_content(private_resolv_path, target_path, has_loopback0=has_loopback0)
    is_regular = os.path.isfile(target_path) and not os.path.islink(target_path)
    needs_write = True
    if is_regular:
        try:
            st = os.stat(target_path)
            with open(target_path, "r", encoding="utf-8") as f:
                existing = f.read()
            owner_ok = (os.geteuid() != 0) or (st.st_uid == 0 and st.st_gid == 0)
            if existing == desired and (st.st_mode & 0o777) == 0o644 and owner_ok:
                needs_write = False
        except OSError:
            needs_write = True

    if needs_write:
        if is_regular and chattr_bin:
            run([chattr_bin, "-i", target_path], check=False)
        if os.path.islink(target_path):
            os.unlink(target_path)
        parent = os.path.dirname(target_path) or "/etc"
        os.makedirs(parent, mode=0o755, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".resolv-", dir=parent)
        try:
            os.fchmod(fd, 0o644)
            if os.geteuid() == 0:
                os.fchown(fd, 0, 0)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as wf:
                wf.write(desired)
                wf.flush()
                os.fsync(wf.fileno())
            os.replace(tmp_path, target_path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    if chattr_bin:
        run([chattr_bin, "+i", target_path], check=False)

def read_resolv_nameservers(path):
    v4, v6 = set(), set()
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            for ip_str in parse_resolv_nameservers_text(f.read()):
                ip = ipaddress.ip_address(ip_str)
                (v4 if ip.version == 4 else v6).add(ip_str)
    return v4, v6

def read_host_ips(path):
    v4, v6 = set(), set()
    for fam, dest in [("-4", v4), ("-6", v6)]:
        r = run(["ip", fam, "route", "show", "default"], check=False)
        for line in r.stdout.splitlines():
            parts = line.split()
            if "via" in parts:
                idx = parts.index("via")
                if idx + 1 < len(parts):
                    addr = parts[idx + 1].split("%")[0]
                    try:
                        ip = ipaddress.ip_address(addr)
                        dest.add(str(ip))
                    except ValueError:
                        pass
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                addr = line.strip().split("%")[0]
                if not addr or addr.startswith("#"):
                    continue
                try:
                    ip = ipaddress.ip_address(addr)
                    if not ip.is_loopback:
                        (v4 if ip.version == 4 else v6).add(str(ip))
                except ValueError:
                    pass
    return v4, v6

SHARED_MARK_HEX = "0x00002604"
LEGACY_MARK_HEX = f"0x{agent_uid:08x}"
NFT_TABLE = f"wsl_agent_sandbox_{agent_uid}"
SHARED_NFT_TABLE = "wsl_agent_sandbox_shared"

def render_nftables_rules(has_loopback0, probe_log_support=True):
    dns_v4, dns_v6 = read_resolv_nameservers(resolv_conf_path)
    host_v4, host_v6 = read_host_ips(host_ips_file)
    net_cfg = policy.get("network", {})
    block_host_and_lan = bool(net_cfg.get("blockHostAndLan", True))
    egress_mode = net_cfg.get("egressMode", "open")
    allowed_domains = net_cfg.get("allowedDomains", [])
    blocked_v4 = []
    blocked_v6 = ["fc00::/7", "fe80::/10"]
    for cidr in net_cfg.get("blockedCidrs", []):
        net = ipaddress.ip_network(cidr, strict=False)
        if net.version == 4:
            blocked_v4.append(str(net))
        else:
            blocked_v6.append(str(net))

    allowed_tcp = sorted({int(p["port"]) for p in net_cfg.get("allowedHostPorts", []) if p.get("protocol") == "tcp"})
    allowed_udp = sorted({int(p["port"]) for p in net_cfg.get("allowedHostPorts", []) if p.get("protocol") == "udp"})

    lines = [
        f"table inet {NFT_TABLE} {{",
    ]

    needs_drop_chain = bool(block_host_and_lan or (egress_mode == "allowlist" and not maintenance_egress_open))
    log_drops = bool(net_cfg.get("logDrops", True)) and probe_log_support
    if needs_drop_chain and log_drops:
        probe_rule = (
            "table inet __box_log_probe {\n"
            "    chain c {\n"
            '        limit rate 5/minute burst 10 packets log prefix "[wsl-agent-sandbox-drop] "\n'
            "        drop\n"
            "    }\n"
            "}\n"
        )
        probe = subprocess.run(["nft", "-c", "-f", "-"], input=probe_rule, text=True, capture_output=True)
        if probe.returncode != 0:
            print(
                f"[box-hardening] WARNING: kernel/nftables log target unavailable ({probe.stderr.strip()}); falling back to unconditional drop without log.",
                file=sys.stderr,
            )
            log_drops = False

    if needs_drop_chain and log_drops:
        lines.extend([
            "    chain log_and_drop {",
            '        limit rate 5/minute burst 10 packets log prefix "[wsl-agent-sandbox-drop] "',
            "        drop",
            "    }",
        ])

    if has_loopback0 and block_host_and_lan:
        lines.extend([
            "    chain mangle_output {",
            "        type route hook output priority mangle; policy accept;",
            f"        meta skuid != {agent_uid} accept",
            f"        ct mark & {SHARED_MARK_HEX} == {SHARED_MARK_HEX} meta mark set meta mark | {SHARED_MARK_HEX} accept",
        ])
        if allowed_tcp:
            ports = ", ".join(str(p) for p in allowed_tcp)
            lines.append(f"        ip daddr 127.0.0.0/8 tcp dport {{ {ports} }} meta mark set meta mark | {SHARED_MARK_HEX} accept")
            lines.append(f"        ip6 daddr ::1 tcp dport {{ {ports} }} meta mark set meta mark | {SHARED_MARK_HEX} accept")
        if allowed_udp:
            ports = ", ".join(str(p) for p in allowed_udp)
            lines.append(f"        ip daddr 127.0.0.0/8 udp dport {{ {ports} }} meta mark set meta mark | {SHARED_MARK_HEX} accept")
            lines.append(f"        ip6 daddr ::1 udp dport {{ {ports} }} meta mark set meta mark | {SHARED_MARK_HEX} accept")
        lines.append("    }")

    drop_action = "jump log_and_drop" if log_drops else "drop"

    lines.extend([
        "    chain output {",
        "        type filter hook output priority 0; policy accept;",
        f"        meta skuid != {agent_uid} accept",
        "        ct state established,related accept",
    ])
    if egress_mode == "allowlist" and not maintenance_egress_open:
        # Block loopback DNS exfiltration (e.g. systemd-resolved on 127.0.0.53/54:53) before allowing loopback proxies.
        lines.append(f'        oifname "lo" udp dport 53 {drop_action}')
        lines.append(f'        oifname "lo" tcp dport 53 {drop_action}')
    lines.append('        oifname "lo" accept')

    if egress_mode != "allowlist" or maintenance_egress_open:
        if dns_v4:
            elems = ", ".join(sorted(dns_v4))
            lines.append(f"        ip daddr {{ {elems} }} udp dport 53 accept")
            lines.append(f"        ip daddr {{ {elems} }} tcp dport 53 accept")
        if dns_v6:
            elems = ", ".join(sorted(dns_v6))
            lines.append(f"        ip6 daddr {{ {elems} }} udp dport 53 accept")
            lines.append(f"        ip6 daddr {{ {elems} }} tcp dport 53 accept")

    for proto, allowed_ports in (("tcp", allowed_tcp), ("udp", allowed_udp)):
        if not allowed_ports:
            continue
        ports = ", ".join(str(p) for p in allowed_ports)
        lines.append(f'        oifname "loopback0" {proto} dport {{ {ports} }} accept')
        if host_v4:
            hosts = ", ".join(sorted(host_v4))
            lines.append(f"        ip daddr {{ {hosts} }} {proto} dport {{ {ports} }} accept")
        if host_v6:
            hosts6 = ", ".join(sorted(host_v6))
            lines.append(f"        ip6 daddr {{ {hosts6} }} {proto} dport {{ {ports} }} accept")

    if block_host_and_lan:
        lines.append(f'        oifname "loopback0" {drop_action}')
        if host_v4:
            hosts = ", ".join(sorted(host_v4))
            lines.append(f"        ip daddr {{ {hosts} }} {drop_action}")
        if host_v6:
            hosts = ", ".join(sorted(host_v6))
            lines.append(f"        ip6 daddr {{ {hosts} }} {drop_action}")
        if blocked_v4:
            cidrs = ", ".join(sorted(set(blocked_v4)))
            lines.append(f"        ip daddr {{ {cidrs} }} {drop_action}")
        if blocked_v6:
            cidrs = ", ".join(sorted(set(blocked_v6)))
            lines.append(f"        ip6 daddr {{ {cidrs} }} {drop_action}")

    if egress_mode == "allowlist" and not maintenance_egress_open:
        # Loopback (127.0.0.1:3128 egress-proxy) is already permitted above via 'oifname "lo" accept'.
        lines.append(f"        {drop_action}")

    lines.extend([
        "    }",
        "}",
    ])

    egress_cfg = {
        "egressMode": egress_mode,
        "allowedDomains": allowed_domains,
        "blockHostAndLan": block_host_and_lan,
        "hostIps": sorted(host_v4 | host_v6),
        "blockedCidrs": sorted(set(blocked_v4 + blocked_v6)),
        "allowedPorts": [443],
        "allowedHttpPorts": [80, 443],
        "listenPort": deterministic_proxy_ports(agent_uid)[0],
        "allowedCallerUid": agent_uid,
    }
    return "\n".join(lines) + "\n", block_host_and_lan, egress_cfg

def install_nftables_rules(conf_file, rules_text):
    atomic_text = (
        f"table inet {NFT_TABLE} {{}}\n"
        f"flush table inet {NFT_TABLE}\n"
        + rules_text
    )
    with open(conf_file, "w", encoding="utf-8") as f:
        f.write(atomic_text)
    os.chmod(conf_file, 0o600)

    # Validate candidate ruleset before touching active tables so failed loads never fail open.
    res_check = run(["nft", "-c", "-f", conf_file], check=False)
    if res_check.returncode != 0:
        print(f"[box-hardening] ERROR validating nftables config: {res_check.stderr}", file=sys.stderr)
        sys.exit(1)

    # Clean up legacy table names only; NFT_TABLE itself is flushed and replaced atomically in one nft -f call.
    run(["nft", "delete", "table", "inet", "wsl_agent_sandbox"], check=False)
    run(["nft", "delete", "table", "inet", "ubuntu_agent_box"], check=False)
    res = run(["nft", "-f", conf_file], check=False)
    if res.returncode != 0:
        print(f"[box-hardening] ERROR loading nftables: {res.stderr}", file=sys.stderr)
        sys.exit(1)

if dry_run_nft:
    probe_logs = os.environ.get("BOX_PROBE_LOG_SUPPORT") == "1"
    nft_text, _, _ = render_nftables_rules(has_loopback0=False, probe_log_support=probe_logs)
    with open(nft_conf_file, "w", encoding="utf-8") as f:
        f.write(nft_text)
    sys.exit(0)

DISALLOWED_BIND_PREFIXES = (
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/var/run",
    "/var/lib",
    "/var/spool",
    "/var/log",
    "/var/cache",
    "/var/backups",
    "/var/mail",
    "/var/opt",
    "/run",
    "/mnt",
    "/shared",
)

def validate_bind_prefix(prefix):
    if not isinstance(prefix, str) or not prefix or not prefix.startswith("/") or "\\" in prefix or "\x00" in prefix:
        raise ValueError(f"Unsafe docker.allowBindPrefixes entry: {prefix!r}")
    if ".." in prefix.split("/"):
        raise ValueError(f"Unsafe docker.allowBindPrefixes entry: {prefix!r}")
    p_clean = posixpath.normpath(prefix)
    if p_clean.startswith("//"):
        p_clean = "/" + p_clean.lstrip("/")
    if p_clean == "/":
        raise ValueError(f"Unsafe docker.allowBindPrefixes entry: {prefix!r}")
    for disallowed in DISALLOWED_BIND_PREFIXES:
        if p_clean == disallowed or p_clean.startswith(disallowed + "/") or disallowed.startswith(p_clean + "/"):
            raise ValueError(f"Unsafe docker.allowBindPrefixes entry: {prefix!r}")
    return p_clean

def bind_prefix_slug(p_clean, agent_home):
    if p_clean == agent_home:
        return "home-agent"
    return "prefix-" + hashlib.sha256(p_clean.encode("utf-8")).hexdigest()[:12]

def resolve_bind_prefixes(policy, agent_home):
    docker_section = policy.get("docker", {})
    raw_prefixes = docker_section.get("allowBindPrefixes", [agent_home])
    if raw_prefixes is None:
        raw_prefixes = [agent_home]
    seen = set()
    resolved = []
    for raw in raw_prefixes:
        p_clean = validate_bind_prefix(raw)
        if p_clean not in seen:
            seen.add(p_clean)
            resolved.append((p_clean, bind_prefix_slug(p_clean, agent_home)))
    return resolved

def open_pinned_bind_prefix_dir(p_clean, agent_home, agent_uid, agent_gid, root_prefix=""):
    """Traverse and create p_clean using O_NOFOLLOW | O_DIRECTORY dirfds, returning a pinned fd."""
    import errno
    import stat as statmod

    open_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
    base_path = root_prefix if root_prefix else "/"
    cur_fd = os.open(base_path, open_flags)
    rel_parts = [part for part in p_clean.split("/") if part]
    cur_guest = ""
    is_under_home = p_clean == agent_home or p_clean.startswith(agent_home + "/")
    try:
        for part in rel_parts:
            cur_guest = f"{cur_guest}/{part}"
            created = False
            try:
                next_fd = os.open(part, open_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, open_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise ValueError(f"Refusing symlink or non-directory in docker.allowBindPrefixes path: {cur_guest}") from exc
                    raise
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"Refusing symlink in docker.allowBindPrefixes path: {cur_guest}") from exc
                if exc.errno == errno.ENOTDIR:
                    raise ValueError(f"docker.allowBindPrefixes path is not a directory: {cur_guest}") from exc
                raise

            st = os.fstat(next_fd)
            if not statmod.S_ISDIR(st.st_mode):
                os.close(next_fd)
                raise ValueError(f"docker.allowBindPrefixes path is not a directory: {cur_guest}")

            if created and (
                (is_under_home and (cur_guest == agent_home or cur_guest.startswith(agent_home + "/")))
                or cur_guest.startswith("/tmp/")
                or cur_guest.startswith("/var/tmp/")
            ):
                os.fchown(next_fd, agent_uid, agent_gid)

            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise

def ensure_bind_prefix_dir(p_clean, agent_home, agent_uid, agent_gid, root_prefix=""):
    """Ensure p_clean exists as a real directory (no symlinks along the path) without fd leak."""
    fd = open_pinned_bind_prefix_dir(p_clean, agent_home, agent_uid, agent_gid, root_prefix=root_prefix)
    os.close(fd)

def build_drvfs_mount_opts(mode, uid, gid):
    """Build hardened DrvFs mount options including nosuid,nodev (plus noexec for ro)."""
    if mode not in ("ro", "rw"):
        raise ValueError(f"Invalid mode {mode}")
    opts = f"{mode},uid={uid},gid={gid},umask=022,metadata,nosuid,nodev"
    if mode == "ro":
        opts += ",noexec"
    return opts

def sync_mount_errors(mount_errors, path="/run/box-root/mount-errors"):
    """Persist failed sharedFolders mount details (0600) or clear stale error state."""
    if not mount_errors:
        if os.path.exists(path):
            os.remove(path)
        return
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for err in mount_errors:
            f.write(err.rstrip("\n") + "\n")
    os.chmod(path, 0o600)

# --- A. Allowlisted Windows shared folders under /shared/<name> ---
if not dry_run_nft:
    sync_resolv_conf(
        resolv_conf_path,
        os.path.join(private_wsl_mnt, "resolv.conf"),
        has_loopback0=os.path.isdir("/sys/class/net/loopback0"),
    )

# --- C. Per-UID nftables firewall (table inet wsl_agent_sandbox) ---
has_loopback0 = run(["ip", "link", "show", "loopback0"], check=False).returncode == 0
nft_text, block_host_and_lan, egress_cfg = render_nftables_rules(has_loopback0=has_loopback0, probe_log_support=True)

egress_port, cred_port = deterministic_proxy_ports(agent_uid)
egress_cfg_file = "/etc/wsl-agent-sandbox/egress-allowlist.json"
egress_cfg_tmp = f"{egress_cfg_file}.tmp.{os.getpid()}"
with open(egress_cfg_tmp, "w", encoding="utf-8") as f:
    json.dump(egress_cfg, f, indent=2)
os.chmod(egress_cfg_tmp, 0o600)
os.replace(egress_cfg_tmp, egress_cfg_file)

def sync_shared_nft_prerouting(enable_shared):
    if enable_shared:
        shared_script = (
            f"table inet {SHARED_NFT_TABLE} {{\n"
            "    chain prerouting {\n"
            "        type filter hook prerouting priority mangle; policy accept;\n"
            "    }\n"
            "}\n"
            f"flush chain inet {SHARED_NFT_TABLE} prerouting\n"
            f'add rule inet {SHARED_NFT_TABLE} prerouting iifname "loopback0" ct mark set ct mark | {SHARED_MARK_HEX}\n'
        )
        r = subprocess.run(["nft", "-f", "-"], input=shared_script, text=True, capture_output=True)
        if r.returncode != 0:
            print(f"[box-hardening] ERROR loading {SHARED_NFT_TABLE}: {r.stderr}", file=sys.stderr)
            sys.exit(1)
    else:
        run(["nft", "delete", "table", "inet", SHARED_NFT_TABLE], check=False)

def any_sandbox_mangle_tables_active():
    res = run(["nft", "list", "tables", "inet"], check=False)
    if res.returncode != 0:
        return False
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "table" and parts[1] == "inet" and parts[2].startswith("wsl_agent_sandbox_"):
            suffix = parts[2][len("wsl_agent_sandbox_"):]
            if suffix.isdigit():
                tbl = run(["nft", "list", "table", "inet", parts[2]], check=False)
                if tbl.returncode == 0 and "chain mangle_output" in tbl.stdout:
                    return True
    return False

def sync_mirrored_ip_rules(enable_uid, enable_shared):
    masked_mark = f"{SHARED_MARK_HEX}/{SHARED_MARK_HEX}"
    for fam, target, wsl_table in [("-4", "127.0.0.0/8", "127"), ("-6", "::1/128", "127")]:
        legacy_and_uid_specs = [
            ["pref", "0", "to", target, "fwmark", LEGACY_MARK_HEX, "lookup", wsl_table],
            ["pref", "0", "to", target, "fwmark", SHARED_MARK_HEX, "lookup", wsl_table],
            ["pref", "0", "to", target, "uidrange", f"{agent_uid}-{agent_uid}", "lookup", "local"],
            ["pref", "0", "not", "to", target, "uidrange", f"{agent_uid}-{agent_uid}", "fwmark", LEGACY_MARK_HEX, "lookup", "local"],
            ["pref", "0", "not", "to", target, "uidrange", f"{agent_uid}-{agent_uid}", "fwmark", SHARED_MARK_HEX, "lookup", "local"],
        ]
        for spec in legacy_and_uid_specs:
            for _ in range(4):
                r = run(["ip", fam, "rule", "del"] + spec, check=False)
                if r.returncode != 0:
                    break
        if enable_uid:
            existing = run(["ip", fam, "rule", "show"], check=False).stdout
            target_prefix = target.split("/")[0]
            has_shared = any(
                ("0x2604/0x2604" in ln or masked_mark in ln)
                and target_prefix in ln
                and f"lookup {wsl_table}" in ln
                for ln in existing.splitlines()
            )
            if not has_shared:
                run(["ip", fam, "rule", "add", "pref", "0", "to", target, "fwmark", masked_mark, "lookup", wsl_table], check=False)
            run(["ip", fam, "rule", "add", "pref", "0", "to", target, "uidrange", f"{agent_uid}-{agent_uid}", "lookup", "local"], check=False)
        elif not enable_shared:
            for mark_spec in (masked_mark, SHARED_MARK_HEX):
                for _ in range(4):
                    r = run(["ip", fam, "rule", "del", "pref", "0", "to", target, "fwmark", mark_spec, "lookup", wsl_table], check=False)
                    if r.returncode != 0:
                        break

install_nftables_rules(nft_conf_file, nft_text)

enable_uid_mirrored = bool(has_loopback0 and block_host_and_lan)
enable_shared_mirrored = bool(has_loopback0 and (enable_uid_mirrored or any_sandbox_mangle_tables_active()))
sync_shared_nft_prerouting(enable_shared_mirrored)
sync_mirrored_ip_rules(enable_uid_mirrored, enable_shared_mirrored)

print(f"[box-hardening] Loaded nftables table inet {NFT_TABLE} for UID {agent_uid} (blockHostAndLan={block_host_and_lan}, maintenanceEgressOpen={maintenance_egress_open}, firewallOnly={firewall_only}).")

if firewall_only:
    sys.exit(0)

mount_errors = []
shared_root = "/shared"
os.makedirs(shared_root, mode=0o755, exist_ok=True)
os.chown(shared_root, 0, 0)

desired_shares = {}
for sf in policy.get("sharedFolders", []):
    name = sf["name"]
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$", name):
        raise ValueError(f"Invalid shared folder name: {name}")
    desired_shares[name] = sf

# Unmount any stale /shared/* mounts not in desired_shares
if os.path.isdir(shared_root):
    for entry in os.listdir(shared_root):
        mp = os.path.join(shared_root, entry)
        if entry not in desired_shares and is_mountpoint(mp):
            run(["mount", "--make-rprivate", mp], check=False)
            run(["umount", "-l", mp], check=False)
            try:
                os.rmdir(mp)
            except OSError:
                pass

for name, sf in desired_shares.items():
    mp = os.path.join(shared_root, name)
    os.makedirs(mp, mode=0o755, exist_ok=True)
    win_path = sf["windowsPath"]
    mode = sf.get("mode", "ro")
    if mode not in ("ro", "rw"):
        raise ValueError(f"Invalid mode {mode} for share {name}")
    # Re-mount cleanly to ensure mode/source always matches policy
    if is_mountpoint(mp):
        run(["mount", "--make-rprivate", mp], check=False)
        run(["umount", "-l", mp], check=False)
    opts = build_drvfs_mount_opts(mode, agent_uid, agent_gid)
    res = run(["mount", "-t", "drvfs", win_path, mp, "-o", opts], check=False)
    if res.returncode != 0:
        detail = res.stderr.strip() or f"exit code {res.returncode}"
        msg = f"Failed mounting {win_path} -> {mp} ({mode}): {detail}"
        print(f"[box-hardening] ERROR: {msg}", file=sys.stderr)
        mount_errors.append(msg)
    else:
        print(f"[box-hardening] Mounted {win_path} -> {mp} ({mode})")

# --- B. Root-only Docker Desktop bind-mount mirrors under /run/box-root/mnt-wsl/box-binds/<distro> ---
bind_prefixes = resolve_bind_prefixes(policy, agent_home)
pinned_prefix_fds = []
try:
    for p_clean, slug in bind_prefixes:
        pinned_fd = open_pinned_bind_prefix_dir(p_clean, agent_home, agent_uid, agent_gid)
        pinned_prefix_fds.append((p_clean, slug, pinned_fd))

    bind_mappings = []
    if is_mountpoint(private_wsl_mnt):
        binds_base = os.path.join(private_wsl_mnt, "box-binds")
        distro_binds = os.path.join(binds_base, distro)
        prefixes_dir = os.path.join(distro_binds, "prefixes")
        os.makedirs(prefixes_dir, mode=0o700, exist_ok=True)
        os.chmod(binds_base, 0o700)
        os.chmod(distro_binds, 0o700)
        os.chmod(prefixes_dir, 0o700)

        # Clean up legacy home-agent mirror if present
        legacy_home_mirror = os.path.join(distro_binds, "home-agent")
        if os.path.exists(legacy_home_mirror) or is_mountpoint(legacy_home_mirror):
            if is_mountpoint(legacy_home_mirror):
                run(["mount", "--make-rprivate", legacy_home_mirror], check=False)
                run(["umount", "-l", legacy_home_mirror], check=False)
            try:
                os.rmdir(legacy_home_mirror)
            except OSError:
                pass

        # Mirror each validated allowBindPrefixes entry under prefixes/<slug> via pinned /proc/self/fd
        active_slugs = set()
        for p_clean, slug, pinned_fd in pinned_prefix_fds:
            active_slugs.add(slug)
            mirror_local = os.path.join(prefixes_dir, slug)
            mirror_daemon = f"/run/desktop/mnt/host/wsl/box-binds/{distro}/prefixes/{slug}"
            os.makedirs(mirror_local, mode=0o700, exist_ok=True)
            if is_mountpoint(mirror_local):
                run(["mount", "--make-rprivate", mirror_local], check=False)
                run(["umount", "-l", mirror_local], check=False)
            run(["mount", "--bind", f"/proc/self/fd/{pinned_fd}", mirror_local], pass_fds=(pinned_fd,))
            bind_mappings.append({
                "guestPrefix": p_clean,
                "daemonPrefix": mirror_daemon,
                "readOnly": False,
            })

        # Clean stale prefix mirrors
        for entry in os.listdir(prefixes_dir):
            if entry not in active_slugs:
                stale = os.path.join(prefixes_dir, entry)
                if is_mountpoint(stale):
                    run(["mount", "--make-rprivate", stale], check=False)
                    run(["umount", "-l", stale], check=False)
                try:
                    os.rmdir(stale)
                except OSError:
                    pass

        # Mirror any sharedFolders with allowDockerBind == true
        shared_mirror_dir = os.path.join(distro_binds, "shared")
        os.makedirs(shared_mirror_dir, mode=0o700, exist_ok=True)
        active_docker_shares = set()
        for name, sf in desired_shares.items():
            if not sf.get("allowDockerBind", False):
                continue
            active_docker_shares.add(name)
            guest_dir = os.path.join(shared_root, name)
            mirror_local = os.path.join(shared_mirror_dir, name)
            mirror_daemon = f"/run/desktop/mnt/host/wsl/box-binds/{distro}/shared/{name}"
            os.makedirs(mirror_local, mode=0o700, exist_ok=True)
            if is_mountpoint(mirror_local):
                run(["mount", "--make-rprivate", mirror_local], check=False)
                run(["umount", "-l", mirror_local], check=False)
            if is_mountpoint(guest_dir):
                run(["mount", "--bind", guest_dir, mirror_local])
                if sf.get("mode", "ro") == "ro":
                    run(["mount", "-o", "remount,ro,bind", mirror_local], check=False)
                bind_mappings.append({
                    "guestPrefix": guest_dir,
                    "daemonPrefix": mirror_daemon,
                    "readOnly": sf.get("mode", "ro") == "ro",
                })
            else:
                msg = f"Skipping allowDockerBind mirror for '{name}' because {guest_dir} is not mounted."
                print(f"[box-hardening] ERROR: {msg}", file=sys.stderr)
                mount_errors.append(msg)

        # Clean stale shared mirrors
        for entry in os.listdir(shared_mirror_dir):
            if entry not in active_docker_shares:
                stale = os.path.join(shared_mirror_dir, entry)
                if is_mountpoint(stale):
                    run(["mount", "--make-rprivate", stale], check=False)
                    run(["umount", "-l", stale], check=False)
                try:
                    os.rmdir(stale)
                except OSError:
                    pass
    else:
        # Still generate bind_mappings even if /mnt/wsl wasn't available yet
        for p_clean, slug, _pinned_fd in pinned_prefix_fds:
            bind_mappings.append({
                "guestPrefix": p_clean,
                "daemonPrefix": f"/run/desktop/mnt/host/wsl/box-binds/{distro}/prefixes/{slug}",
                "readOnly": False,
            })
finally:
    for _p, _s, pinned_fd in pinned_prefix_fds:
        try:
            os.close(pinned_fd)
        except OSError:
            pass
    sync_mount_errors(mount_errors)

docker_cfg = policy.get("docker", {})
force_internal = bool(docker_cfg.get("forceInternalNetwork", False))
allowed_registries = docker_cfg.get("allowedRegistries", [])
effective_buildkit = bool(docker_cfg.get("allowBuildKit", True)) and not force_internal and not allowed_registries
compiled_docker_policy = {
    "enabled": bool(docker_cfg.get("enabled", True)),
    "allowBuildKit": effective_buildkit,
    "allowCapAdd": docker_cfg.get("allowCapAdd", []),
    "denyEndpoints": docker_cfg.get("denyEndpoints", [
        "/plugins", "/swarm", "/services", "/nodes", "/secrets", "/configs", "/tasks"
    ]),
    "allowPortBindings": bool(docker_cfg.get("allowPortBindings", True)),
    "forceLoopbackPortBindings": bool(docker_cfg.get("forceLoopbackPortBindings", True)),
    "allowedPublishedPorts": [int(p) for p in docker_cfg.get("allowedPublishedPorts", [])],
    "forceInternalNetwork": bool(docker_cfg.get("forceInternalNetwork", False)),
    "defaultLimits": docker_cfg.get("defaultLimits", {}),
    "maxLimits": docker_cfg.get("maxLimits", {}),
    "allowedRegistries": docker_cfg.get("allowedRegistries", []),
    "bindMappings": bind_mappings,
    "distroName": distro,
}
if is_mountpoint(private_wsl_mnt):
    eph_local = os.path.join(private_wsl_mnt, "box-binds", distro, "ephemeral")
    os.makedirs(eph_local, mode=0o700, exist_ok=True)
    compiled_docker_policy["ephemeralBindRoot"] = eph_local
    compiled_docker_policy["ephemeralDaemonRoot"] = f"/run/desktop/mnt/host/wsl/box-binds/{distro}/ephemeral"
with open(docker_policy_file, "w", encoding="utf-8") as f:
    json.dump(compiled_docker_policy, f, indent=2)
os.chmod(docker_policy_file, 0o600)

# --- B2. World-readable non-secret verify-policy.json for policy-aware verification ---
pkgs = policy.get("packages", {})
apt_pkgs = set(pkgs.get("apt", []) or [])
expected_tools = ["python3"]
if "git" in apt_pkgs:
    expected_tools.insert(0, "git")
if pkgs.get("installDockerCli", False):
    expected_tools.append("docker")
if pkgs.get("installUv", False):
    expected_tools.append("uv")
    if pkgs.get("installAider", False):
        expected_tools.append("aider")
if pkgs.get("installNodeLts", False):
    expected_tools.append("node")
    if pkgs.get("installPnpm", False):
        expected_tools.append("pnpm")
    if pkgs.get("installGeminiCli", False):
        expected_tools.append("gemini")
    if pkgs.get("installClaudeCode", False):
        expected_tools.append("claude")
    if pkgs.get("installCodexCli", False):
        expected_tools.append("codex")
    if pkgs.get("installOpenCode", False):
        expected_tools.append("opencode")
    if pkgs.get("installPlaywrightChromium", False) or pkgs.get("installPlaywrightFirefox", False):
        expected_tools.append("playwright")
if pkgs.get("installKubectl", False):
    expected_tools.append("kubectl")
if pkgs.get("installHelm", False):
    expected_tools.append("helm")
if pkgs.get("installOpenTofu", False):
    expected_tools.append("tofu")
if pkgs.get("installTerraform", False):
    expected_tools.append("terraform")
if pkgs.get("installAwsCli", False):
    expected_tools.append("aws")
if pkgs.get("installGcloudCli", False):
    expected_tools.append("gcloud")
if pkgs.get("installAzureCli", False) or pkgs.get("installAzureDevopsCli", False):
    expected_tools.append("az")
if pkgs.get("installGithubCli", False):
    expected_tools.append("gh")
if pkgs.get("installJiraCli", False):
    expected_tools.append("jira")
if pkgs.get("installUpctl", False):
    expected_tools.append("upctl")
if pkgs.get("installDotnetSdk", False):
    expected_tools.append("dotnet")
if pkgs.get("installRust", False):
    expected_tools.extend(["rustc", "cargo", "rustup"])

verify_policy = {
    "dockerEnabled": bool(docker_cfg.get("enabled", True)),
    "allowPortBindings": bool(docker_cfg.get("allowPortBindings", True)),
    "forceLoopbackPortBindings": bool(docker_cfg.get("forceLoopbackPortBindings", True)),
    "forceInternalNetwork": bool(docker_cfg.get("forceInternalNetwork", False)),
    "allowedRegistries": docker_cfg.get("allowedRegistries", []),
    "blockHostAndLan": bool(policy.get("network", {}).get("blockHostAndLan", True)),
    "egressMode": policy.get("network", {}).get("egressMode", "open"),
    "allowedDomains": policy.get("network", {}).get("allowedDomains", []),
    "expectedTools": expected_tools,
    "checkDockerCompose": bool(pkgs.get("installDockerCli", False)),
    "checkAzureDevopsExt": bool(pkgs.get("installAzureDevopsCli", False)),
    "egressProxyPort": deterministic_proxy_ports(agent_uid)[0],
    "credentialProxyPort": deterministic_proxy_ports(agent_uid)[1],
}
verify_tmp = f"{verify_policy_file}.tmp.{os.getpid()}"
with open(verify_tmp, "w", encoding="utf-8") as f:
    json.dump(verify_policy, f, indent=2)
os.chmod(verify_tmp, 0o644)
os.replace(verify_tmp, verify_policy_file)

# --- D. Optional per-UID systemd resource quotas (user-<uid>.slice) ---
slice_dir = f"/etc/systemd/system/user-{agent_uid}.slice.d"
dropin_path = os.path.join(slice_dir, "50-wsl-agent-sandbox.conf")
res_cfg = policy.get("resources") or {}
slice_lines = []
if res_cfg.get("memoryMax"):
    slice_lines.append(f"MemoryMax={res_cfg['memoryMax']}")
if res_cfg.get("cpuQuota"):
    slice_lines.append(f"CPUQuota={res_cfg['cpuQuota']}")
if res_cfg.get("tasksMax") is not None:
    slice_lines.append(f"TasksMax={int(res_cfg['tasksMax'])}")

if slice_lines:
    os.makedirs(slice_dir, mode=0o755, exist_ok=True)
    with open(dropin_path, "w", encoding="utf-8") as f:
        f.write("[Slice]\n" + "\n".join(slice_lines) + "\n")
    os.chmod(dropin_path, 0o644)
    if os.path.isdir("/run/systemd/system"):
        r = run(["systemctl", "daemon-reload"], check=False)
        if r.returncode != 0:
            print(f"[box-hardening] WARNING: systemctl daemon-reload failed: {r.stderr.strip()}", file=sys.stderr)
    print(f"[box-hardening] Configured {dropin_path}: {', '.join(slice_lines)}")
elif os.path.exists(dropin_path):
    os.remove(dropin_path)
    if os.path.isdir("/run/systemd/system"):
        r = run(["systemctl", "daemon-reload"], check=False)
        if r.returncode != 0:
            print(f"[box-hardening] WARNING: systemctl daemon-reload failed: {r.stderr.strip()}", file=sys.stderr)
    print(f"[box-hardening] Removed {dropin_path} (no resources quota configured).")
PYEOF
