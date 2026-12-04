#!/usr/bin/env python3
"""Synchronize dynamic agent instructions (.md), supplementary SKILL.md files,
and multi-cloud/GitHub profile switchers (use-gcloud, use-aws, use-github, box-context) inside
wsl-agent-sandbox.

Never writes secret values (tokens, private keys, passwords) into any
instruction, skill, or summary file.
"""

import argparse
import datetime
import errno
import json
import os
import stat
import sys
import tempfile
import time

MARKER_BEGIN = "# >>> wsl-agent-sandbox >>>"
MARKER_END = "# <<< wsl-agent-sandbox <<<"

USE_GCLOUD_SCRIPT = """#!/usr/bin/env python3
import configparser
import json
import os
import re
import shlex
import sys
import tempfile

HOME = os.path.expanduser("~")
STATE_DIR = os.path.join(HOME, ".config", "wsl-agent-sandbox")
SUMMARY_JSON = os.path.join(STATE_DIR, "context-summary.json")
OVERRIDES_FILE = os.path.join(STATE_DIR, "active-overrides.env")
GCLOUD_DIR = os.path.join(HOME, ".config", "gcloud")
CONFIGS_DIR = os.path.join(GCLOUD_DIR, "configurations")
ACTIVE_CFG_FILE = os.path.join(GCLOUD_DIR, "active_config")


def load_gcloud_projects():
    projects = []
    if os.path.isfile(SUMMARY_JSON):
        try:
            with open(SUMMARY_JSON, "r", encoding="utf-8") as f:
                st = json.load(f)
            gc = ((st.get("seededServices") or {}).get("gcloud")) or {}
            details = gc.get("projects")
            if isinstance(details, list) and details:
                projects.extend(details)
        except Exception:
            pass
    seen = {p.get("name") for p in projects if p.get("name")}
    if os.path.isdir(CONFIGS_DIR):
        for fname in sorted(os.listdir(CONFIGS_DIR)):
            if not fname.startswith("config_"):
                continue
            cname = fname[len("config_"):]
            if not cname or cname in seen:
                continue
            cfg_path = os.path.join(CONFIGS_DIR, fname)
            cp = configparser.RawConfigParser()
            try:
                cp.read(cfg_path, encoding="utf-8")
            except Exception:
                continue
            proj = cp.get("core", "project", fallback="")
            acct = cp.get("core", "account", fallback="")
            reg = cp.get("compute", "region", fallback="")
            zn = cp.get("compute", "zone", fallback="")
            kp = os.path.join(STATE_DIR, "keys", f"gcloud-{cname}.json")
            if not os.path.isfile(kp):
                alt = os.path.join(STATE_DIR, "keys", "gcloud-service-account.json")
                kp = alt if os.path.isfile(alt) else ""
            projects.append({
                "name": cname,
                "project": proj,
                "clientEmail": acct,
                "region": reg,
                "zone": zn,
                "keyPath": kp,
                "setAdc": bool(kp),
            })
    return projects


def get_active_config_name():
    if os.path.isfile(ACTIVE_CFG_FILE):
        try:
            with open(ACTIVE_CFG_FILE, "r", encoding="utf-8") as f:
                val = f.read().strip()
            if val:
                return val
        except Exception:
            pass
    return "default"


def update_overrides_section(section_name, lines):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    existing = ""
    if os.path.isfile(OVERRIDES_FILE):
        try:
            with open(OVERRIDES_FILE, "r", encoding="utf-8") as f:
                existing = f.read()
        except Exception:
            existing = ""
    begin_tag = f"# >>> {section_name} >>>"
    end_tag = f"# <<< {section_name} <<<"
    pattern = re.compile(
        r"^" + re.escape(begin_tag) + r"\\n.*?^" + re.escape(end_tag) + r"\\n?",
        re.MULTILINE | re.DOTALL,
    )
    cleaned = pattern.sub("", existing).strip()
    block = "\\n".join([begin_tag] + lines + [end_tag])
    new_text = (cleaned + "\\n\\n" + block + "\\n") if cleaned else (block + "\\n")
    fd, tmp_path = tempfile.mkstemp(prefix=".overrides-", dir=STATE_DIR)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_text)
        os.replace(tmp_path, OVERRIDES_FILE)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main():
    args = sys.argv[1:]
    projects = load_gcloud_projects()
    active_name = get_active_config_name()

    if not args or args[0] in ("-l", "--list", "list"):
        if not projects:
            print("[use-gcloud] No seeded or configured gcloud projects found.")
            return 0
        print("Available gcloud configurations:")
        for p in projects:
            marker = "*" if p.get("name") == active_name else " "
            proj_id = p.get("project") or "(unset)"
            acct = p.get("clientEmail") or "(unset)"
            reg = f", region={p['region']}" if p.get("region") else ""
            print(f"  {marker} {p['name']} (project={proj_id}, account={acct}{reg})")
        return 0

    if args[0] in ("-h", "--help", "help"):
        print("Usage: use-gcloud [<configuration-name-or-project-id> | --list]")
        return 0

    target = args[0].strip()
    matched = None
    for p in projects:
        if p.get("name") == target or p.get("project") == target:
            matched = p
            break

    if not matched:
        avail = ", ".join(p.get("name", "") for p in projects if p.get("name")) or "(none)"
        print(
            f"[use-gcloud] ERROR: Unknown gcloud configuration or project '{target}'. Available: {avail}",
            file=sys.stderr,
        )
        return 1

    cfg_name = matched["name"]
    os.makedirs(GCLOUD_DIR, mode=0o700, exist_ok=True)
    with open(ACTIVE_CFG_FILE, "w", encoding="utf-8") as f:
        f.write(cfg_name + "\\n")
    os.chmod(ACTIVE_CFG_FILE, 0o600)

    lines = [f"export CLOUDSDK_ACTIVE_CONFIG_NAME={shlex.quote(cfg_name)}"]
    key_path = matched.get("keyPath") or ""
    if key_path and os.path.isfile(key_path):
        lines.append(f"export GOOGLE_APPLICATION_CREDENTIALS={shlex.quote(key_path)}")
    proj_id = matched.get("project") or ""
    if proj_id:
        lines.append(f"export GOOGLE_CLOUD_PROJECT={shlex.quote(proj_id)}")
        lines.append(f"export CLOUDSDK_CORE_PROJECT={shlex.quote(proj_id)}")
    else:
        lines.append("unset GOOGLE_CLOUD_PROJECT CLOUDSDK_CORE_PROJECT")
    region = matched.get("region") or ""
    if region:
        lines.append(f"export CLOUDSDK_COMPUTE_REGION={shlex.quote(region)}")
    else:
        lines.append("unset CLOUDSDK_COMPUTE_REGION")
    zone = matched.get("zone") or ""
    if zone:
        lines.append(f"export CLOUDSDK_COMPUTE_ZONE={shlex.quote(zone)}")
    else:
        lines.append("unset CLOUDSDK_COMPUTE_ZONE")

    update_overrides_section("gcloud", lines)
    print(
        f"[use-gcloud] Activated '{cfg_name}' (project={proj_id or 'unset'}, "
        f"account={matched.get('clientEmail') or 'unset'}, "
        f"GOOGLE_APPLICATION_CREDENTIALS={key_path or 'unchanged'})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
"""

USE_AWS_SCRIPT = """#!/usr/bin/env python3
import configparser
import json
import os
import re
import shlex
import sys
import tempfile

HOME = os.path.expanduser("~")
STATE_DIR = os.path.join(HOME, ".config", "wsl-agent-sandbox")
SUMMARY_JSON = os.path.join(STATE_DIR, "context-summary.json")
OVERRIDES_FILE = os.path.join(STATE_DIR, "active-overrides.env")
AWS_CRED_FILE = os.path.join(HOME, ".aws", "credentials")
AWS_CONF_FILE = os.path.join(HOME, ".aws", "config")


def load_aws_profiles():
    profiles = []
    if os.path.isfile(SUMMARY_JSON):
        try:
            with open(SUMMARY_JSON, "r", encoding="utf-8") as f:
                st = json.load(f)
            aws = ((st.get("seededServices") or {}).get("aws")) or {}
            for p in aws.get("profiles") or []:
                if p and p not in profiles:
                    profiles.append(p)
        except Exception:
            pass
    for path, strip_prefix in ((AWS_CRED_FILE, False), (AWS_CONF_FILE, True)):
        if os.path.isfile(path):
            cp = configparser.RawConfigParser()
            try:
                cp.read(path, encoding="utf-8")
                for sec in cp.sections():
                    name = sec[len("profile "):].strip() if (strip_prefix and sec.startswith("profile ")) else sec.strip()
                    if name and name not in profiles:
                        profiles.append(name)
            except Exception:
                pass
    return profiles


def update_overrides_section(section_name, lines):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    existing = ""
    if os.path.isfile(OVERRIDES_FILE):
        try:
            with open(OVERRIDES_FILE, "r", encoding="utf-8") as f:
                existing = f.read()
        except Exception:
            existing = ""
    begin_tag = f"# >>> {section_name} >>>"
    end_tag = f"# <<< {section_name} <<<"
    pattern = re.compile(
        r"^" + re.escape(begin_tag) + r"\\n.*?^" + re.escape(end_tag) + r"\\n?",
        re.MULTILINE | re.DOTALL,
    )
    cleaned = pattern.sub("", existing).strip()
    block = "\\n".join([begin_tag] + lines + [end_tag])
    new_text = (cleaned + "\\n\\n" + block + "\\n") if cleaned else (block + "\\n")
    fd, tmp_path = tempfile.mkstemp(prefix=".overrides-", dir=STATE_DIR)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_text)
        os.replace(tmp_path, OVERRIDES_FILE)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def get_active_aws_profile():
    if os.path.isfile(OVERRIDES_FILE):
        try:
            with open(OVERRIDES_FILE, "r", encoding="utf-8") as f:
                text = f.read()
            m = re.search(
                r"^# >>> aws >>>\\n(.*?)^# <<< aws <<<",
                text,
                re.MULTILINE | re.DOTALL,
            )
            if m:
                for line in m.group(1).splitlines():
                    pm = re.match(r"^export AWS_PROFILE=(.+)$", line.strip())
                    if pm:
                        parts = shlex.split(pm.group(1))
                        if parts and parts[0]:
                            return parts[0]
        except Exception:
            pass
    env_prof = os.environ.get("AWS_PROFILE", "").strip()
    if env_prof:
        return env_prof
    if os.path.isfile(SUMMARY_JSON):
        try:
            with open(SUMMARY_JSON, "r", encoding="utf-8") as f:
                st = json.load(f)
            aws = ((st.get("seededServices") or {}).get("aws")) or {}
            def_prof = str(aws.get("defaultProfile") or "").strip()
            if def_prof:
                return def_prof
        except Exception:
            pass
    return "default"


def main():
    args = sys.argv[1:]
    profiles = load_aws_profiles()
    active_prof = get_active_aws_profile()

    if not args or args[0] in ("-l", "--list", "list"):
        if not profiles:
            print("[use-aws] No seeded or configured AWS profiles found.")
            return 0
        print("Available AWS profiles:")
        for p in profiles:
            marker = "*" if p == active_prof else " "
            print(f"  {marker} {p}")
        return 0

    if args[0] in ("-h", "--help", "help"):
        print("Usage: use-aws [<profile-name> | --list]")
        return 0

    target = args[0].strip()
    if profiles and target not in profiles:
        avail = ", ".join(profiles)
        print(f"[use-aws] ERROR: Unknown AWS profile '{target}'. Available: {avail}", file=sys.stderr)
        return 1

    update_overrides_section("aws", [f"export AWS_PROFILE={shlex.quote(target)}"])
    print(f"[use-aws] Activated AWS profile '{target}' (AWS_PROFILE={target})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
"""

USE_GITHUB_SCRIPT = """#!/usr/bin/env python3
import json
import os
import re
import shlex
import sys
import tempfile

HOME = os.path.expanduser("~")
STATE_DIR = os.path.join(HOME, ".config", "wsl-agent-sandbox")
GH_PROFILES_FILE = os.path.join(STATE_DIR, "github-profiles.json")
OVERRIDES_FILE = os.path.join(STATE_DIR, "active-overrides.env")
GH_HOSTS_FILE = os.path.join(HOME, ".config", "gh", "hosts.yml")


def load_github_profiles():
    if os.path.isfile(GH_PROFILES_FILE):
        try:
            with open(GH_PROFILES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data.get("defaultProfile", "default"), (data.get("profiles") or [])
        except Exception:
            pass
    return "default", []


def parse_gh_hosts_yml(text):
    blocks = {}
    order = []
    cur_host = None
    cur_lines = []
    for line in text.splitlines():
        if line and not line.startswith((" ", "\\t", "#")) and line.rstrip().endswith(":"):
            if cur_host is not None:
                blocks[cur_host] = cur_lines
            cur_host = line.rstrip()[:-1].strip().strip("'\\"")
            if cur_host not in order:
                order.append(cur_host)
            cur_lines = []
        elif cur_host is not None:
            cur_lines.append(line)
    if cur_host is not None:
        blocks[cur_host] = cur_lines
    return order, blocks


def update_overrides_section(section_name, lines):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    existing = ""
    if os.path.isfile(OVERRIDES_FILE):
        try:
            with open(OVERRIDES_FILE, "r", encoding="utf-8") as f:
                existing = f.read()
        except Exception:
            existing = ""
    begin_tag = f"# >>> {section_name} >>>"
    end_tag = f"# <<< {section_name} <<<"
    pattern = re.compile(
        r"^" + re.escape(begin_tag) + r"\\n.*?^" + re.escape(end_tag) + r"\\n?",
        re.MULTILINE | re.DOTALL,
    )
    cleaned = pattern.sub("", existing).strip()
    block = "\\n".join([begin_tag] + lines + [end_tag])
    new_text = (cleaned + "\\n\\n" + block + "\\n") if cleaned else (block + "\\n")
    fd, tmp_path = tempfile.mkstemp(prefix=".overrides-", dir=STATE_DIR)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_text)
        os.replace(tmp_path, OVERRIDES_FILE)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main():
    args = sys.argv[1:]
    default_prof, profiles = load_github_profiles()
    active_prof = os.environ.get("WSL_BOX_GITHUB_PROFILE") or default_prof

    if not args or args[0] in ("-l", "--list", "list"):
        if not profiles:
            print("[use-github] No seeded GitHub token profiles found.")
            return 0
        print("Available GitHub token profiles:")
        for p in profiles:
            marker = "*" if p.get("name") == active_prof else " "
            owner = p.get("owner") or p.get("name")
            host = p.get("hostname", "github.com")
            user = f", user={p['user']}" if p.get("user") else ""
            print(f"  {marker} {p['name']} (owner={owner}, host={host}{user})")
        return 0

    if args[0] in ("-h", "--help", "help"):
        print("Usage: use-github [<profile-name-or-owner> | --list]")
        return 0

    target = args[0].strip()
    matched = None
    for p in profiles:
        if p.get("name") == target or p.get("owner") == target:
            matched = p
            break

    if not matched:
        avail = ", ".join(p.get("name", "") for p in profiles if p.get("name")) or "(none)"
        print(
            f"[use-github] ERROR: Unknown GitHub profile or owner '{target}'. Available: {avail}",
            file=sys.stderr,
        )
        return 1

    prof_name = matched["name"]
    hostname = matched.get("hostname", "github.com")
    token = matched["token"]
    user = matched.get("user", "")
    git_proto = matched.get("gitProtocol", "https")
    proxy_url = matched.get("proxyBaseUrl", "")
    proxy_gh_cli = bool(matched.get("proxyGhCli", False)) and bool(proxy_url)

    os.makedirs(os.path.dirname(GH_HOSTS_FILE), mode=0o700, exist_ok=True)
    existing_hosts = ""
    if os.path.isfile(GH_HOSTS_FILE):
        try:
            with open(GH_HOSTS_FILE, "r", encoding="utf-8") as f:
                existing_hosts = f.read()
        except Exception:
            existing_hosts = ""
    order, blocks = parse_gh_hosts_yml(existing_hosts)
    if proxy_url:
        blocks.pop(hostname, None)
    else:
        if hostname not in order:
            order.append(hostname)
        h_lines = [
            f"    git_protocol: {git_proto}",
            f"    oauth_token: {json.dumps(str(token))}",
        ]
        if user:
            h_lines.append(f"    user: {json.dumps(str(user))}")
        blocks[hostname] = h_lines
    out_lines = []
    for h in order:
        if h in blocks:
            out_lines.append(f"{h}:")
            out_lines.extend(blocks[h])
    if out_lines:
        with open(GH_HOSTS_FILE, "w", encoding="utf-8") as f:
            f.write("\\n".join(out_lines) + "\\n")
        os.chmod(GH_HOSTS_FILE, 0o600)
    elif os.path.isfile(GH_HOSTS_FILE):
        try:
            os.unlink(GH_HOSTS_FILE)
        except OSError:
            pass

    lines = [f"export WSL_BOX_GITHUB_PROFILE={shlex.quote(prof_name)}"]
    if proxy_url:
        lines.append(f"export GITHUB_API_URL={shlex.quote(proxy_url)}")
        if matched.get("exportEnv", True):
            lines.append(f"export GITHUB_TOKEN={shlex.quote(token)}")
        else:
            lines.append("unset GITHUB_TOKEN")
        if proxy_gh_cli:
            proxy_origin = proxy_url.rsplit("/github", 1)[0] if proxy_url.endswith("/github") else proxy_url
            lines.append(f"export WSL_BOX_GH_PROXY_URL={shlex.quote(proxy_origin)}")
            if hostname != "github.com":
                lines.append(f"export GH_HOST={shlex.quote(hostname)}")
                if matched.get("exportEnv", True):
                    lines.append(f"export GH_ENTERPRISE_TOKEN={shlex.quote(token)}")
                    lines.append("unset GH_TOKEN")
                else:
                    lines.append("unset GH_TOKEN GH_ENTERPRISE_TOKEN")
            else:
                lines.append("unset GH_TOKEN GH_ENTERPRISE_TOKEN GH_HOST")
        else:
            lines.append("unset GH_TOKEN GH_ENTERPRISE_TOKEN WSL_BOX_GH_PROXY_URL GH_HOST")
    elif matched.get("exportEnv", True):
        if hostname == "github.com":
            lines.append(f"export GH_TOKEN={shlex.quote(token)}")
            lines.append("unset GH_ENTERPRISE_TOKEN GITHUB_API_URL GITHUB_TOKEN WSL_BOX_GH_PROXY_URL GH_HOST")
        else:
            lines.append(f"export GH_ENTERPRISE_TOKEN={shlex.quote(token)}")
            lines.append("unset GH_TOKEN GITHUB_API_URL GITHUB_TOKEN WSL_BOX_GH_PROXY_URL GH_HOST")
    else:
        lines.append("unset GH_TOKEN GH_ENTERPRISE_TOKEN GITHUB_API_URL GITHUB_TOKEN WSL_BOX_GH_PROXY_URL GH_HOST")

    update_overrides_section("github", lines)
    owner = matched.get("owner") or prof_name
    print(f"[use-github] Activated GitHub profile '{prof_name}' (owner={owner}, host={hostname})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
"""

EXPLAIN_CATALOG = {
    "network": {
        "title": "Network Isolation & Outbound Egress",
        "schemaSection": "network",
        "schemaKeys": ["blockHostAndLan", "allowedHostPorts", "blockedCidrs", "logDrops", "egressMode", "allowedDomains"],
        "summaryKey": "network",
        "symptoms": [
            "403 Forbidden from egress-proxy (127.0.0.1:3128) when accessing unallowed external domains in allowlist mode",
            "Connection timed out / nftables drop when connecting to Windows host services or RFC1918/LAN/Tailscale IPs",
            "Direct DNS (UDP/TCP 53), raw UDP, or ICMP failing when egressMode='allowlist' forces HTTP/HTTPS proxy use",
        ],
        "settings": [
            {
                "setting": "network.allowedDomains",
                "summary": "Allow additional HTTPS/HTTP domains or presets (e.g. 'apt', 'pypi', 'npm', 'github') when egressMode='allowlist'.",
                "safestAlternative": "Add only the exact required hostname or official toolchain preset instead of switching egressMode to 'open'.",
                "configExample": '{"network": {"egressMode": "allowlist", "allowedDomains": ["github", "pypi", "api.example.com"]}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "Any allowlisted domain can be used as an outbound HTTP/HTTPS exfiltration channel for workspace data.",
                    "Wildcard subdomains (*.example.com) expand trust to all subdomains under that domain.",
                ],
                "lockdownSteps": "Remove temporary entries from network.allowedDomains in box.local.json and run .\\box.ps1 apply.",
            },
            {
                "setting": "network.allowedHostPorts",
                "summary": "Allow agent processes to reach specific TCP/UDP ports on the Windows host (e.g. local Ollama or database).",
                "safestAlternative": "Expose only the specific loopback/host port needed with allowedHostPorts rather than setting blockHostAndLan=false.",
                "configExample": '{"network": {"allowedHostPorts": [{"port": 11434, "protocol": "tcp", "comment": "Ollama"}]}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "Any process inside the sandbox can connect to and interact with the exposed Windows host service.",
                    "Unauthenticated local host services (databases, local APIs, LLM servers) become reachable from inside WSL.",
                ],
                "lockdownSteps": "Remove unused entries from network.allowedHostPorts in box.local.json and run .\\box.ps1 apply.",
            },
            {
                "setting": "network.egressMode",
                "summary": "Controls outbound internet access ('open' allows direct internet; 'allowlist' enforces HTTP/HTTPS proxy allowlist).",
                "safestAlternative": "Keep egressMode='allowlist' with targeted network.allowedDomains entries.",
                "configExample": '{"network": {"egressMode": "open"}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "Setting egressMode='open' permits arbitrary outbound internet connections over any TCP/UDP port and protocol.",
                    "Greatly increases risk of silent data exfiltration or downloading unvetted payloads.",
                ],
                "lockdownSteps": "Set network.egressMode back to 'allowlist' with minimal allowedDomains in box.local.json and run .\\box.ps1 apply.",
            },
            {
                "setting": "network.blockHostAndLan",
                "summary": "Blocks outbound connections from the agent UID to Windows host IPs and RFC1918/link-local/CGNAT LAN ranges.",
                "safestAlternative": "Use network.allowedHostPorts for specific Windows host ports instead of disabling blockHostAndLan.",
                "configExample": '{"network": {"blockHostAndLan": false}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "Exposes all Windows host listening services, local LAN devices, routers, and Tailscale/CGNAT peers to the sandbox.",
                    "Enables lateral movement and local network scanning from compromised dependencies or prompts.",
                ],
                "lockdownSteps": "Restore network.blockHostAndLan=true in box.local.json and run .\\box.ps1 apply.",
            },
        ],
    },
    "docker": {
        "title": "Docker Policy Proxy & Container Isolation",
        "schemaSection": "docker",
        "schemaKeys": [
            "enabled",
            "allowBindPrefixes",
            "allowBuildKit",
            "allowCapAdd",
            "denyEndpoints",
            "allowPortBindings",
            "forceLoopbackPortBindings",
            "allowedPublishedPorts",
            "forceInternalNetwork",
            "defaultLimits",
            "maxLimits",
            "allowedRegistries",
        ],
        "summaryKey": "docker",
        "symptoms": [
            "docker-policy-proxy 403 Forbidden on bind mounts outside allowBindPrefixes, --privileged, --network=host, or cap-add",
            "403 Forbidden on /grpc, /session, or POST /build?version=2 when BuildKit is disabled or forceInternalNetwork/allowedRegistries is active",
            "403 Forbidden on /images/get, DELETE /images/*, or POST /images/prune under per-distro tenant isolation",
            "403 Forbidden when tmpfs size exceeds maxLimits.memoryBytes or image registry is not in allowedRegistries",
        ],
        "settings": [
            {
                "setting": "docker.allowBindPrefixes",
                "summary": "Controls which Linux directories inside WSL can be bind-mounted into containers.",
                "safestAlternative": "Work inside /home/<agent> (allowed by default) or mark a specific read-only sharedFolder with allowDockerBind=true.",
                "configExample": '{"docker": {"allowBindPrefixes": ["/home/agent"]}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "Broadening bind prefixes exposes additional WSL or shared host paths into Docker containers.",
                    "Never add system directories (/etc, /var/run) or Windows drive roots.",
                ],
                "lockdownSteps": "Reset docker.allowBindPrefixes to ['/home/agent'] (or [] if unneeded) and run .\\box.ps1 apply.",
            },
            {
                "setting": "docker.forceInternalNetwork",
                "summary": "Forces containers onto isolated/internal Docker networks so containers cannot reach host.docker.internal or external internet.",
                "safestAlternative": "Keep forceInternalNetwork=true and run multi-container builds or tests with --network=none where possible.",
                "configExample": '{"docker": {"forceInternalNetwork": false}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "When forceInternalNetwork=false, containers on Docker Desktop's default bridge can reach host.docker.internal and Windows host/LAN ports, bypassing WSL nftables.",
                    "Also re-enables BuildKit unless allowBuildKit=false or allowedRegistries is set.",
                ],
                "lockdownSteps": "Set docker.forceInternalNetwork=true in box.local.json and run .\\box.ps1 apply.",
            },
            {
                "setting": "docker.allowedRegistries",
                "summary": "Restricts image pulls, container images, and legacy Dockerfile FROM bases to an explicit registry allowlist.",
                "safestAlternative": "Add only trusted registries (e.g. 'docker.io', 'ghcr.io') instead of clearing allowedRegistries.",
                "configExample": '{"docker": {"allowedRegistries": ["docker.io", "ghcr.io"]}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "Clearing allowedRegistries permits pulling arbitrary third-party or attacker-controlled container images.",
                ],
                "lockdownSteps": "Restore docker.allowedRegistries in box.local.json and run .\\box.ps1 apply.",
            },
            {
                "setting": "docker.allowBuildKit",
                "summary": "Enables BuildKit (/grpc, /session, /build?version=2) when network/registry restrictions are not active.",
                "safestAlternative": "Use legacy docker build without BuildKit when forceInternalNetwork or allowedRegistries is active.",
                "configExample": '{"docker": {"allowBuildKit": true}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "BuildKit gRPC/session streams bypass legacy Dockerfile/context inspection and are auto-disabled whenever forceInternalNetwork or allowedRegistries is enabled.",
                ],
                "lockdownSteps": "Set docker.allowBuildKit=false (or enable forceInternalNetwork/allowedRegistries) and run .\\box.ps1 apply.",
            },
            {
                "setting": "docker.allowCapAdd",
                "summary": "Allowlists specific Linux capabilities that containers may add via --cap-add (dangerous caps remain blocked).",
                "safestAlternative": "Avoid extra capabilities entirely; run rootless/unprivileged workloads inside containers.",
                "configExample": '{"docker": {"allowCapAdd": ["NET_BIND_SERVICE"]}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "Extra Linux capabilities increase container privilege and potential kernel/container-escape attack surface.",
                ],
                "lockdownSteps": "Clear docker.allowCapAdd to [] in box.local.json and run .\\box.ps1 apply.",
            },
        ],
    },
    "shared-folders": {
        "title": "Windows Host Shared Folders",
        "schemaSection": "sharedFolders",
        "schemaKeys": ["name", "windowsPath", "mode", "allowDockerBind"],
        "summaryKey": "sharedFolders",
        "symptoms": [
            "Read-only file system errors when attempting to modify files under /shared/<name>",
            "docker-policy-proxy 403 Forbidden when bind-mounting /shared/<name> without allowDockerBind=true",
            "Needed Windows project directory is absent under /shared/",
        ],
        "settings": [
            {
                "setting": "sharedFolders",
                "summary": "Selectively mounts specific Windows folders into /shared/<name> (default is empty deny-all).",
                "safestAlternative": "Use git bundles via push-repo / pull-diff (zero host filesystem exposure), or mount a narrow project subfolder with mode='ro' and allowDockerBind=false.",
                "configExample": '{"sharedFolders": [{"name": "repo", "windowsPath": "C:\\\\Projects\\\\my-app", "mode": "ro", "allowDockerBind": false}]}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "mode='rw' lets sandboxed agents or scripts modify, delete, or corrupt files directly on the Windows host.",
                    "allowDockerBind=true additionally exposes the shared folder to Docker containers.",
                    "Sharing broad directories (such as user profile or C:\\) exposes unrelated host secrets and personal files.",
                ],
                "lockdownSteps": "Switch mode back to 'ro', set allowDockerBind=false, or remove unused entries from sharedFolders and run .\\box.ps1 apply.",
            },
        ],
    },
    "secrets": {
        "title": "Managed Credentials, Proxies & Secret Lifecycle",
        "schemaSection": "secrets",
        "schemaKeys": ["manifestPath"],
        "summaryKey": "seededServices",
        "symptoms": [
            "Missing cloud/git/API CLI credentials inside WSL (401/403 or unauthenticated CLI error)",
            "credential-proxy 403/502 when calling Jira/GitHub/Claude/Gemini proxyInject routes to blocked private/HTTP upstreams",
            "Expired temporary credentials cleared automatically by box-ttl-sweep / systemd TTL timers",
        ],
        "settings": [
            {
                "setting": "secrets.json (proxyInject, agent-proxy, -Ttl)",
                "summary": "Seeds credentials over stdin from Windows (supports dpapi://, op://, bw://, azkv://, awssm://, gcpsm:// vaults).",
                "safestAlternative": "Always prefer proxyInject=true (credential-proxy), git/ssh mode='agent-proxy', and finite -Ttl (e.g. 2h) so raw tokens/keys never sit in ~/.config or ~/.ssh.",
                "configExample": '".\\\\box.ps1 seed-secrets -Service github,aws -Ttl 2h"',
                "windowsCommand": ".\\box.ps1 seed-secrets -Ttl 2h",
                "inherentRisks": [
                    "Disabling proxyInject or agent-proxy writes plaintext tokens or private keys into agent-readable files inside WSL.",
                    "Omitting -Ttl leaves credentials active indefinitely across reboots until manually revoked.",
                ],
                "lockdownSteps": "Revoke unused credentials immediately from Windows via .\\box.ps1 clear-secrets -Service <name> (or .\\box.ps1 clear-secrets).",
            },
        ],
    },
    "tools": {
        "title": "Opt-In Toolchains & Packages",
        "schemaSection": "packages",
        "schemaKeys": [
            "apt",
            "installDockerCli",
            "installUv",
            "installNodeLts",
            "installPnpm",
            "installGeminiCli",
            "installClaudeCode",
            "installKubectl",
            "installAwsCli",
            "installGcloudCli",
            "installAzureCli",
            "installAzureDevopsCli",
            "installGithubCli",
            "installJiraCli",
            "installUpctl",
            "installDotnetSdk",
            "installRust",
            "installCodexCli",
            "installOpenCode",
            "installAider",
            "installHelm",
            "installOpenTofu",
            "installTerraform",
            "installPlaywrightChromium",
            "installPlaywrightFirefox",
        ],
        "summaryKey": "packages",
        "symptoms": [
            "command not found for opt-in tools (cargo, dotnet, kubectl, aws, gcloud, az, gh, tofu, terraform, helm, playwright)",
        ],
        "settings": [
            {
                "setting": "packages.install* / packages.apt",
                "summary": "Installs signed/checksum-verified toolchains and APT packages during provisioning or .\\box.ps1 apply.",
                "safestAlternative": "Install lightweight language tools in user-space inside /home/<agent> (uv tool install, pip --user, npm install -g) when egress permits.",
                "configExample": '{"packages": {"installRust": true, "apt": ["graphviz"]}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "Each extra root-installed package/toolchain increases binary footprint and supply-chain exposure inside the sandbox.",
                ],
                "lockdownSteps": "Set unused packages.install* flags back to false or remove extra apt packages in box.local.json and run .\\box.ps1 apply.",
            },
        ],
    },
    "resources": {
        "title": "Systemd Slice & Container Resource Quotas",
        "schemaSection": "resources",
        "schemaKeys": ["memoryMax", "cpuQuota", "tasksMax"],
        "summaryKey": "resources",
        "symptoms": [
            "Process killed (OOM / SIGKILL) or fork failure (EAGAIN) under user-<uid>.slice or container maxLimits",
        ],
        "settings": [
            {
                "setting": "resources.memoryMax / cpuQuota / tasksMax",
                "summary": "Caps total RAM, CPU share, and PIDs/tasks for the non-root agent systemd slice (and docker.maxLimits caps containers).",
                "safestAlternative": "Optimize build parallelism (e.g. -j2) instead of removing resource limits.",
                "configExample": '{"resources": {"memoryMax": "8G", "cpuQuota": "200%", "tasksMax": 512}}',
                "windowsCommand": ".\\box.ps1 apply",
                "inherentRisks": [
                    "Removing or raising resource caps allows runaway builds, memory leaks, or fork bombs to starve the Windows host and WSL2 VM.",
                ],
                "lockdownSteps": "Keep finite resources.memoryMax, cpuQuota, tasksMax, and docker.maxLimits configured in box.local.json.",
            },
        ],
    },
    "wsl-isolation": {
        "title": "Non-Root Privilege, /mnt/c & Windows Interop Isolation",
        "schemaSection": "agentUser",
        "schemaKeys": ["name", "uid", "gid"],
        "summaryKey": "agentUser",
        "symptoms": [
            "sudo: command not found or permission denied writing /etc or /usr",
            "/mnt/c is missing/empty or Windows .exe binaries cannot be executed from WSL",
        ],
        "settings": [
            {
                "setting": "Core containment invariants (non-configurable)",
                "summary": "The agent runs unprivileged with no sudo, disabled /mnt/c automount, and disabled Windows .exe binfmt interop.",
                "safestAlternative": "Install dependencies in user-space under /home/<agent>; use .\\box.ps1 root-shell from Windows for admin tasks, sharedFolders/push-repo for files, and allowedHostPorts for Windows services.",
                "configExample": '".\\\\box.ps1 root-shell"',
                "windowsCommand": ".\\box.ps1 root-shell",
                "inherentRisks": [
                    "Granting sudo, /mnt/c, or Windows interop would defeat the core sandbox privilege boundary and give sandboxed code direct host control.",
                ],
                "lockdownSteps": "Enforced automatically on every boot and verified by .\\box.ps1 verify.",
            },
        ],
    },
}


BOX_CONTEXT_SCRIPT = r"""#!/usr/bin/env python3
import json
import os
import sys

HOME = os.path.expanduser("~")
STATE_DIR = os.path.join(HOME, ".config", "wsl-agent-sandbox")
SUMMARY_JSON = os.path.join(STATE_DIR, "context-summary.json")
CONTEXT_MD = os.path.join(STATE_DIR, "SANDBOX_CONTEXT.md")
EXPLAIN_CATALOG = json.loads(r'''__EXPLAIN_CATALOG_JSON__''')


def load_summary():
    if os.path.isfile(SUMMARY_JSON):
        try:
            with open(SUMMARY_JSON, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def render_explain_topic_md(topic, entry, live_state):
    lines = [
        f"# Sandbox Guide: {entry['title']} (`{topic}`)",
        "",
        f"- **Schema Section**: `{entry['schemaSection']}`",
        f"- **Relevant Keys**: {', '.join(f'`{k}`' for k in entry['schemaKeys'])}",
        "",
        "## Live State",
    ]
    if live_state is not None:
        lines.append("```json")
        lines.append(json.dumps(live_state, indent=2))
        lines.append("```")
    else:
        lines.append("- `(context-summary.json not initialized yet)`")

    lines.extend(["", "## Common Symptoms"])
    for sym in entry.get("symptoms") or []:
        lines.append(f"- {sym}")

    lines.extend(["", "## Settings, Least-Privilege Alternatives & Risks"])
    for st in entry.get("settings") or []:
        lines.append(f"### `{st['setting']}`")
        lines.append(f"- **Purpose**: {st['summary']}")
        lines.append(f"- **Safest Alternative First**: {st['safestAlternative']}")
        lines.append(f"- **Windows Host Config (`box.local.json` / CLI)**: `{st['configExample']}`")
        lines.append(f"- **Apply Command (Windows)**: `{st['windowsCommand']}`")
        lines.append("- **Inherent Security Risks**:")
        for r in st.get("inherentRisks") or []:
            lines.append(f"  - {r}")
        lines.append(f"- **Lockdown / Revert**: {st['lockdownSteps']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def evaluate_posture(summary):
    findings = []
    net = (summary or {}).get("network") or {}
    docker = (summary or {}).get("docker") or {}
    shares = (summary or {}).get("sharedFolders") or []
    res = (summary or {}).get("resources") or {}
    svcs = (summary or {}).get("seededServices") or {}

    if net and not net.get("blockHostAndLan", True):
        findings.append({
            "id": "network.blockHostAndLan",
            "severity": "high",
            "setting": "network.blockHostAndLan",
            "currentState": "false",
            "risk": "Agent processes can reach Windows host listening services, local LAN devices, and Tailscale/CGNAT peers.",
            "lockdown": 'Set `"network": {"blockHostAndLan": true}` in `box.local.json` and run `.\\box.ps1 apply`.',
        })
    if net.get("egressMode") == "open":
        findings.append({
            "id": "network.egressMode",
            "severity": "medium",
            "setting": "network.egressMode",
            "currentState": '"open"',
            "risk": "Direct outbound internet access is unrestricted, allowing arbitrary external connections and data exfiltration.",
            "lockdown": 'Switch `"network": {"egressMode": "allowlist", "allowedDomains": [...]}` in `box.local.json` and run `.\\box.ps1 apply`.',
        })
    open_ports = net.get("allowedHostPorts") or []
    if open_ports:
        port_desc = ", ".join(f"{p.get('port')}/{p.get('protocol', 'tcp')}" for p in open_ports)
        findings.append({
            "id": "network.allowedHostPorts",
            "severity": "info",
            "setting": "network.allowedHostPorts",
            "currentState": port_desc,
            "risk": "Exposed Windows host ports are reachable from inside the sandbox.",
            "lockdown": "Remove any unused entries from `network.allowedHostPorts` in `box.local.json` and run `.\\box.ps1 apply`.",
        })

    rw_shares = [s["mountPath"] for s in shares if s.get("mode") == "rw"]
    if rw_shares:
        findings.append({
            "id": "sharedFolders.rw",
            "severity": "high",
            "setting": "sharedFolders[].mode",
            "currentState": ", ".join(rw_shares) + " (rw)",
            "risk": "Sandbox processes can modify, overwrite, or delete files directly on the Windows host in read-write shares.",
            "lockdown": 'Switch `mode` back to `"ro"` or remove unused shares from `sharedFolders` in `box.local.json` and run `.\\box.ps1 apply`.',
        })
    docker_shares = [s["mountPath"] for s in shares if s.get("allowDockerBind")]
    if docker_shares:
        findings.append({
            "id": "sharedFolders.allowDockerBind",
            "severity": "medium",
            "setting": "sharedFolders[].allowDockerBind",
            "currentState": ", ".join(docker_shares),
            "risk": "Containers can bind-mount the shared Windows host directory.",
            "lockdown": 'Set `"allowDockerBind": false` on shares no longer needed by Docker and run `.\\box.ps1 apply`.',
        })

    if docker.get("enabled", True):
        if not docker.get("forceLoopbackPortBindings", True):
            findings.append({
                "id": "docker.forceLoopbackPortBindings",
                "severity": "high",
                "setting": "docker.forceLoopbackPortBindings",
                "currentState": "false",
                "risk": "Containers may bind published ports on non-loopback interfaces (0.0.0.0).",
                "lockdown": 'Set `"docker": {"forceLoopbackPortBindings": true}` in `box.local.json` and run `.\\box.ps1 apply`.',
            })
        if docker.get("allowCapAdd"):
            findings.append({
                "id": "docker.allowCapAdd",
                "severity": "high",
                "setting": "docker.allowCapAdd",
                "currentState": ", ".join(docker["allowCapAdd"]),
                "risk": "Containers are permitted to request extra Linux kernel capabilities.",
                "lockdown": 'Clear `"docker": {"allowCapAdd": []}` in `box.local.json` and run `.\\box.ps1 apply`.',
            })
        if not docker.get("forceInternalNetwork", False):
            findings.append({
                "id": "docker.forceInternalNetwork",
                "severity": "medium",
                "setting": "docker.forceInternalNetwork",
                "currentState": "false",
                "risk": "Containers on the default Docker Desktop bridge can reach `host.docker.internal` and Windows host ports, bypassing WSL `nftables`.",
                "lockdown": 'Set `"docker": {"forceInternalNetwork": true}` in `box.local.json` and run `.\\box.ps1 apply`.',
            })
        if docker.get("allowBuildKit", True) and not docker.get("forceInternalNetwork", False) and not (docker.get("allowedRegistries") or []):
            findings.append({
                "id": "docker.allowBuildKit",
                "severity": "medium",
                "setting": "docker.allowBuildKit",
                "currentState": "true",
                "risk": "BuildKit gRPC/session streams bypass legacy Dockerfile/context inspection.",
                "lockdown": 'Set `"docker": {"allowBuildKit": false}` (or enable `forceInternalNetwork`/`allowedRegistries`) in `box.local.json` and run `.\\box.ps1 apply`.',
            })
        if not (docker.get("allowedRegistries") or []):
            findings.append({
                "id": "docker.allowedRegistries",
                "severity": "info",
                "setting": "docker.allowedRegistries",
                "currentState": "(unrestricted)",
                "risk": "Containers can pull images from any reachable public registry.",
                "lockdown": 'Restrict `"docker": {"allowedRegistries": ["docker.io", "ghcr.io"]}` in `box.local.json` and run `.\\box.ps1 apply`.',
            })

    if not res.get("memoryMax") and not res.get("cpuQuota") and res.get("tasksMax") is None:
        findings.append({
            "id": "resources.quotas",
            "severity": "info",
            "setting": "resources",
            "currentState": "(none configured)",
            "risk": "No systemd slice memory, CPU, or tasks cap is configured for the agent user slice.",
            "lockdown": 'Configure `"resources": {"memoryMax": "8G", "cpuQuota": "200%", "tasksMax": 512}` in `box.local.json` and run `.\\box.ps1 apply`.',
        })

    no_ttl = sorted(name for name, meta in svcs.items() if not ((meta or {}).get("hasTtl") or (meta or {}).get("expiresAt")))
    if no_ttl:
        findings.append({
            "id": "secrets.noTtl",
            "severity": "medium",
            "setting": "secrets TTL",
            "currentState": ", ".join(no_ttl) + " (no TTL)",
            "risk": "Seeded credentials without an expiration TTL remain active across restarts until manually cleared.",
            "lockdown": 'Re-seed temporary secrets with `-Ttl <duration>` or revoke unused services via `.\\box.ps1 clear-secrets -Service <name>`.',
        })

    unbrokered = []
    for name, meta in sorted(svcs.items()):
        m = meta or {}
        if name in ("github", "jira", "gemini", "claude") and m.get("proxyInject") is False:
            unbrokered.append(f"{name} (proxyInject=false)")
        elif name in ("git", "ssh") and m.get("mode") != "agent-proxy":
            unbrokered.append(f"{name} (mode={m.get('mode', 'files')})")
    if unbrokered:
        findings.append({
            "id": "secrets.unbrokered",
            "severity": "info",
            "setting": "secrets brokering",
            "currentState": ", ".join(unbrokered),
            "risk": "Direct credential files/tokens are readable inside the sandbox instead of being brokered by root proxies.",
            "lockdown": 'Use `"proxyInject": true` (credential-proxy) or `"mode": "agent-proxy"` in `secrets.json` where supported.',
        })

    counts = {"high": 0, "medium": 0, "info": 0}
    for item in findings:
        sev = item["severity"]
        counts[sev] = counts.get(sev, 0) + 1
    return {
        "hardenedBaseline": counts["high"] == 0 and counts["medium"] == 0,
        "counts": counts,
        "findings": findings,
    }


def render_posture_markdown(report):
    lines = ["# wsl-agent-sandbox Posture & Lockdown Advisor", ""]
    counts = report["counts"]
    if report["hardenedBaseline"] and not report["findings"]:
        lines.append("Baseline status: **Hardened** (no high or medium relaxations detected).")
        return "\n".join(lines) + "\n"

    status_label = "Hardened (informational notes only)" if report["hardenedBaseline"] else "Relaxed settings detected"
    lines.append(
        f"Baseline status: **{status_label}** — `high={counts['high']}`, `medium={counts['medium']}`, `info={counts['info']}`"
    )
    lines.append("")
    for sev in ("high", "medium", "info"):
        sev_items = [f for f in report["findings"] if f["severity"] == sev]
        if not sev_items:
            continue
        lines.append(f"## {sev.upper()} Findings")
        for f in sev_items:
            lines.append(f"- **`{f['setting']}`** (current: `{f['currentState']}`)")
            lines.append(f"  - **Risk**: {f['risk']}")
            lines.append(f"  - **Lockdown**: {f['lockdown']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def handle_posture(as_json):
    summary = load_summary()
    report = evaluate_posture(summary)
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(render_posture_markdown(report))
    return 0


def handle_explain(args, as_json):
    topics = sorted(EXPLAIN_CATALOG.keys())
    if "--list" in args or not args:
        payload = {
            "topics": [
                {"topic": t, "title": EXPLAIN_CATALOG[t]["title"], "schemaSection": EXPLAIN_CATALOG[t]["schemaSection"]}
                for t in topics
            ]
        }
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            print("# Available `box-context --explain` Topics\n")
            for item in payload["topics"]:
                print(f"- `{item['topic']}`: {item['title']} (schema: `{item['schemaSection']}`)")
        return 0

    topic = args[0].strip().lower()
    if topic not in EXPLAIN_CATALOG:
        sys.stderr.write(f"Unknown --explain topic: {topic!r}. Available topics: {', '.join(topics)}\n")
        return 2

    entry = EXPLAIN_CATALOG[topic]
    summary = load_summary()
    live_state = summary.get(entry.get("summaryKey")) if summary else None
    if as_json:
        print(json.dumps({"topic": topic, "liveState": live_state, **entry}, indent=2))
    else:
        sys.stdout.write(render_explain_topic_md(topic, entry, live_state))
    return 0


def main():
    argv = sys.argv[1:]
    as_json = "--json" in argv
    clean_args = [a for a in argv if a != "--json"]

    if "--explain" in clean_args:
        idx = clean_args.index("--explain")
        explain_args = clean_args[idx + 1:]
        return handle_explain(explain_args, as_json)

    if "--posture" in clean_args or "--audit" in clean_args:
        return handle_posture(as_json)

    if as_json:
        if os.path.isfile(SUMMARY_JSON):
            with open(SUMMARY_JSON, "r", encoding="utf-8") as f:
                sys.stdout.write(f.read())
            return 0
        print("{}")
        return 0
    if os.path.isfile(CONTEXT_MD):
        with open(CONTEXT_MD, "r", encoding="utf-8") as f:
            sys.stdout.write(f.read())
        return 0
    print("wsl-agent-sandbox context not initialized yet.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
"""


def render_box_context_script():
    catalog_json = json.dumps(EXPLAIN_CATALOG, indent=2)
    if "'''" in catalog_json:
        raise ValueError("EXPLAIN_CATALOG JSON cannot contain triple single quotes")
    return BOX_CONTEXT_SCRIPT.replace("__EXPLAIN_CATALOG_JSON__", catalog_json)


def build_context_summary(policy, seeded_state):
    agent_user = policy.get("agentUser") or {}
    agent_name = agent_user.get("name", "agent")
    agent_uid = int(agent_user.get("uid", 26040))
    distro_name = policy.get("distroName", "wsl-agent-sandbox")

    shared_folders = []
    for sf in policy.get("sharedFolders") or []:
        if not isinstance(sf, dict) or not sf.get("name"):
            continue
        shared_folders.append({
            "name": sf["name"],
            "mountPath": f"/shared/{sf['name']}",
            "mode": sf.get("mode", "ro"),
            "allowDockerBind": bool(sf.get("allowDockerBind", False)),
        })

    net = policy.get("network") or {}
    allowed_ports = []
    for p in net.get("allowedHostPorts") or []:
        if isinstance(p, dict) and p.get("port"):
            allowed_ports.append({
                "port": int(p["port"]),
                "protocol": p.get("protocol", "tcp"),
                "comment": p.get("comment", ""),
            })

    docker_cfg = policy.get("docker") or {}
    raw_bind_prefixes = docker_cfg.get("allowBindPrefixes")
    if raw_bind_prefixes is None:
        bind_prefixes = [f"/home/{agent_name}"]
    else:
        bind_prefixes = list(raw_bind_prefixes)
    for sf in shared_folders:
        if sf["allowDockerBind"] and sf["mountPath"] not in bind_prefixes:
            bind_prefixes.append(sf["mountPath"])

    svcs = (seeded_state or {}).get("services") or {}
    seeded_summary = {}
    for svc_name in sorted(svcs.keys()):
        meta = svcs[svc_name] or {}
        entry = {
            "updatedAt": meta.get("updatedAt", ""),
            "hasTtl": bool(meta.get("expiresAt")),
        }
        if meta.get("expiresAt"):
            entry["expiresAt"] = meta["expiresAt"]
        if svc_name == "gcloud":
            entry["defaultProject"] = meta.get("defaultProject", "default")
            entry["profiles"] = meta.get("profiles") or []
            entry["projects"] = [
                {
                    "name": p.get("name", "default"),
                    "project": p.get("project", ""),
                    "clientEmail": p.get("clientEmail", ""),
                    "region": p.get("region", ""),
                    "zone": p.get("zone", ""),
                    "keyPath": p.get("keyPath", ""),
                }
                for p in (meta.get("projectDetails") or [])
            ]
            if not entry["projects"] and (meta.get("project") or meta.get("clientEmail")):
                entry["projects"] = [{
                    "name": meta.get("defaultProject", "default"),
                    "project": meta.get("project", ""),
                    "clientEmail": meta.get("clientEmail", ""),
                    "region": "",
                    "zone": "",
                    "keyPath": meta.get("keyPath", ""),
                }]
        elif svc_name == "aws":
            entry["profiles"] = meta.get("profiles") or []
            entry["defaultProfile"] = meta.get("defaultProfile") or (entry["profiles"][0] if entry["profiles"] else "default")
        elif svc_name in ("git", "ssh"):
            entry["mode"] = meta.get("mode", "files")
            entry["hosts"] = meta.get("hosts") or []
            entry["keys"] = meta.get("keys") or []
            if meta.get("userEmail"):
                entry["userEmail"] = meta["userEmail"]
            if meta.get("signingKey"):
                entry["signingKey"] = meta["signingKey"]
        elif svc_name == "github":
            entry["hosts"] = meta.get("hosts") or ["github.com"]
            entry["defaultProfile"] = meta.get("defaultProfile", "default")
            entry["profiles"] = [
                {
                    "name": p.get("name", "default"),
                    "owner": p.get("owner") or p.get("name", "default"),
                    "hostname": p.get("hostname", "github.com"),
                    "user": p.get("user", ""),
                    "gitProtocol": p.get("gitProtocol", "https"),
                    "proxyInject": bool(p.get("proxyInject", False)),
                }
                for p in (meta.get("profileDetails") or [])
            ]
            entry["proxyInject"] = bool(meta.get("proxyInject")) or any(
                p["proxyInject"] for p in entry["profiles"]
            )
        elif svc_name == "kubectl":
            entry["mode"] = meta.get("mode", "kubeconfig")
            if meta.get("context"):
                entry["context"] = meta["context"]
            if meta.get("namespace"):
                entry["namespace"] = meta["namespace"]
        elif svc_name == "jira":
            if meta.get("server"):
                entry["server"] = meta["server"]
            if meta.get("projectKey"):
                entry["projectKey"] = meta["projectKey"]
            entry["proxyInject"] = bool(meta.get("proxyInject")) or str(meta.get("server") or "").startswith("http://127.0.0.1:")
        elif svc_name == "azureDevops":
            if meta.get("organization"):
                entry["organization"] = meta["organization"]
            if meta.get("project"):
                entry["project"] = meta["project"]
        elif svc_name == "gemini":
            env_list = meta.get("envVars") or []
            entry["proxyInject"] = bool(meta.get("proxyInject")) or ("GOOGLE_GEMINI_BASE_URL" in env_list)
        elif svc_name == "claude":
            env_list = meta.get("envVars") or []
            entry["proxyInject"] = bool(meta.get("proxyInject")) or ("ANTHROPIC_BASE_URL" in env_list)
        if meta.get("envVars"):
            entry["envVars"] = meta["envVars"]
        seeded_summary[svc_name] = entry

    docker_def = docker_cfg.get("defaultLimits") or {}
    docker_max = docker_cfg.get("maxLimits") or {}
    res_cfg = policy.get("resources") or {}
    pkgs_cfg = policy.get("packages") or {}
    agent_ctx_cfg = policy.get("agentContext") or {}
    sync_mode = agent_ctx_cfg.get("instructionSyncMode") or "none"
    if sync_mode not in ("none", "skill-only", "pointer", "summary"):
        sync_mode = "none"
    include_posture_hints = bool(agent_ctx_cfg.get("includePostureHints", True))

    return {
        "distroName": distro_name,
        "agentUser": {"name": agent_name, "uid": agent_uid, "home": f"/home/{agent_name}"},
        "agentContext": {
            "instructionSyncMode": sync_mode,
            "includePostureHints": include_posture_hints,
        },
        "network": {
            "blockHostAndLan": bool(net.get("blockHostAndLan", True)),
            "egressMode": net.get("egressMode", "open"),
            "allowedDomains": list(net.get("allowedDomains") or []),
            "allowedHostPorts": allowed_ports,
            "blockedCidrs": list(net.get("blockedCidrs") or []),
            "logDrops": bool(net.get("logDrops", True)),
        },
        "docker": {
            "enabled": bool(docker_cfg.get("enabled", True)),
            "allowBindPrefixes": bind_prefixes,
            "forceLoopbackPortBindings": bool(docker_cfg.get("forceLoopbackPortBindings", True)),
            "forceInternalNetwork": bool(docker_cfg.get("forceInternalNetwork", False)),
            "allowBuildKit": bool(docker_cfg.get("allowBuildKit", True)),
            "allowedRegistries": list(docker_cfg.get("allowedRegistries") or []),
            "allowCapAdd": list(docker_cfg.get("allowCapAdd") or []),
            "denyEndpoints": list(docker_cfg.get("denyEndpoints") or []),
            "defaultLimits": {
                k: docker_def[k] for k in ("memoryBytes", "nanoCpus", "pidsLimit") if docker_def.get(k) is not None
            },
            "maxLimits": {
                k: docker_max[k] for k in ("memoryBytes", "nanoCpus", "pidsLimit") if docker_max.get(k) is not None
            },
            "tenantIsolation": bool(distro_name),
        },
        "resources": {
            "memoryMax": res_cfg.get("memoryMax", ""),
            "cpuQuota": res_cfg.get("cpuQuota", ""),
            "tasksMax": res_cfg.get("tasksMax"),
        },
        "packages": {
            "enabledTools": sorted(k for k, v in pkgs_cfg.items() if k.startswith("install") and bool(v)),
            "disabledTools": sorted(k for k, v in pkgs_cfg.items() if k.startswith("install") and not bool(v)),
            "apt": list(pkgs_cfg.get("apt") or []),
        },
        "sharedFolders": shared_folders,
        "seededServices": seeded_summary,
    }


def _evaluate_posture_counts(summary):
    """Return (high_count, medium_count) matching box-context --posture baseline checks."""
    net = (summary or {}).get("network") or {}
    docker = (summary or {}).get("docker") or {}
    shares = (summary or {}).get("sharedFolders") or []
    res = (summary or {}).get("resources") or {}
    high = 0
    medium = 0
    if net and not net.get("blockHostAndLan", True):
        high += 1
    if net.get("egressMode") == "open":
        medium += 1
    if any(s.get("mode") == "rw" for s in shares):
        high += 1
    if any(s.get("allowDockerBind") for s in shares):
        medium += 1
    if docker.get("enabled", True):
        if not docker.get("forceLoopbackPortBindings", True):
            high += 1
        if docker.get("allowCapAdd"):
            high += 1
        if not docker.get("forceInternalNetwork", False):
            medium += 1
        if docker.get("allowBuildKit", True) and not docker.get("forceInternalNetwork", False) and not (docker.get("allowedRegistries") or []):
            medium += 1
    if not res.get("memoryMax") or not res.get("cpuQuota") or res.get("tasksMax") is None:
        medium += 1
    return high, medium


def render_context_markdown(summary):
    agent = summary["agentUser"]
    net = summary["network"]
    docker = summary["docker"]
    shares = summary["sharedFolders"]
    svcs = summary["seededServices"]

    lines = [
        "# wsl-agent-sandbox Environment Context",
        "",
        "You are running inside **`wsl-agent-sandbox`** (hardened Ubuntu 26.04 LTS WSL2 sandbox).",
        "Run `box-context` (or `box-context --json`) at any time to inspect the live environment.",
        "",
        "## 1. Sandbox Boundaries & Tooling Rules",
        f"- **User & Privilege**: Non-root `{agent['name']}` (UID `{agent['uid']}`), **no `sudo`** (`root` is locked). Install packages in user-space (`uv tool install`, `pip --user`, `npm install -g`, `pnpm`, `cargo install`, `dotnet tool install -g`).",
        "- **Filesystem**: Windows drives (`/mnt/c`) and Windows `.exe` interop are disabled.",
    ]
    if shares:
        share_items = ", ".join(
            f"`{s['mountPath']}` ({s['mode']}" + (", docker-bind allowed" if s["allowDockerBind"] else "") + ")"
            for s in shares
        )
        lines.append(f"- **Active `/shared` Mounts**: {share_items}")
    else:
        lines.append(f"- **Active `/shared` Mounts**: `(none — work inside {agent['home']})`")

    if docker["enabled"]:
        if docker["allowBindPrefixes"]:
            prefixes = ", ".join(f"`{p}`" for p in docker["allowBindPrefixes"])
            bind_clause = f"Bind mounts (`-v` / `--mount`) are **only allowed inside {prefixes}**."
        else:
            bind_clause = "Bind mounts (`-v` / `--mount`) are **denied by policy** (`allowBindPrefixes` is empty)."
        extra_docker = []
        if docker.get("allowedRegistries"):
            extra_docker.append("allowed registries: " + ", ".join(f"`{r}`" for r in docker["allowedRegistries"]))
        if not docker.get("allowBuildKit", True) or docker.get("forceInternalNetwork") or docker.get("allowedRegistries"):
            extra_docker.append("BuildKit disabled")
        if docker.get("forceInternalNetwork"):
            extra_docker.append("internal/isolated container networking forced")
        if docker.get("allowCapAdd"):
            extra_docker.append("allowCapAdd: " + ", ".join(f"`{c}`" for c in docker["allowCapAdd"]))
        if docker.get("tenantIsolation"):
            extra_docker.append("per-distro tenant isolation active (including `/images/*` export/delete/prune)")
        max_lim = docker.get("maxLimits") or {}
        if max_lim:
            lim_parts = [f"{k}=`{v}`" for k, v in max_lim.items()]
            extra_docker.append("maxLimits: " + ", ".join(lim_parts))
        extra_clause = f" ({'; '.join(extra_docker)})." if extra_docker else ""
        lines.append(
            f"- **Docker (`docker-policy-proxy`)**: Enabled via `/var/run/docker.sock`. {bind_clause} `--privileged`, `--network=host`, `--pid=host`, `--ipc=host`, non-allowed `cap-add`, and non-loopback port bindings (`-p 0.0.0.0:...`) are blocked (use `-p 127.0.0.1:<host>:<container>` or `-p <host>:<container>`).{extra_clause}"
        )
    else:
        lines.append("- **Docker**: Disabled by policy (`docker.enabled=false`).")

    if net["blockHostAndLan"]:
        if net["allowedHostPorts"]:
            port_items = ", ".join(
                f"`{p['port']}/{p['protocol']}`" + (f" ({p['comment']})" if p.get("comment") else "")
                for p in net["allowedHostPorts"]
            )
            host_lan_clause = f"Direct traffic to Windows host & RFC1918 LAN is blocked except allowed host ports: {port_items}."
        else:
            host_lan_clause = "Direct traffic to Windows host & RFC1918 LAN is blocked; local WSL `127.0.0.1` services work normally."
    else:
        host_lan_clause = "Windows host & LAN blocking is disabled by policy (`blockHostAndLan=false`)."

    egress_mode = net.get("egressMode", "open")
    if egress_mode == "allowlist":
        allowed_domains = net.get("allowedDomains") or []
        domain_desc = ", ".join(f"`{d}`" for d in allowed_domains) if allowed_domains else "`(none)`"
        egress_clause = (
            f"Outbound internet is restricted (`egressMode=allowlist`) via the root HTTP/HTTPS egress proxy (`HTTP_PROXY`/`HTTPS_PROXY`); "
            f"allowed domains/presets: {domain_desc}."
        )
    else:
        egress_clause = 'Outbound internet egress is `"open"`.'

    lines.append(f"- **Network**: {host_lan_clause} {egress_clause}")

    res_cfg = summary.get("resources") or {}
    res_parts = []
    if res_cfg.get("memoryMax"):
        res_parts.append(f"memoryMax=`{res_cfg['memoryMax']}`")
    if res_cfg.get("cpuQuota"):
        res_parts.append(f"cpuQuota=`{res_cfg['cpuQuota']}`")
    if res_cfg.get("tasksMax") is not None:
        res_parts.append(f"tasksMax=`{res_cfg['tasksMax']}`")
    if res_parts:
        lines.append(f"- **Resources (systemd slice)**: {', '.join(res_parts)}.")

    pkgs_cfg = summary.get("packages") or {}
    enabled_tools = pkgs_cfg.get("enabledTools") or []
    disabled_tools = pkgs_cfg.get("disabledTools") or []
    if enabled_tools or disabled_tools:
        enabled_str = ", ".join(f"`{t}`" for t in enabled_tools) if enabled_tools else "`(none)`"
        lines.append(
            f"- **Opt-In Toolchains (`packages`)**: Enabled: {enabled_str}; {len(disabled_tools)} opt-in `install*` flag(s) disabled (`box-context --json` for full list)."
        )

    lines.append("")
    lines.append("## 2. Seeded Cloud, Git & CLI Credentials")
    if not svcs:
        lines.append("- No managed CLI secrets are currently seeded (run `.\\box.ps1 seed-secrets` from Windows to seed).")
    else:
        if "gcloud" in svcs:
            gc = svcs["gcloud"]
            projs = gc.get("projects") or []
            def_p = gc.get("defaultProject", "default")
            if projs:
                p_desc = ", ".join(
                    f"`{p['name']}` (project=`{p.get('project') or 'unset'}`, account=`{p.get('clientEmail') or 'unset'}`"
                    + (f", region=`{p['region']}`" if p.get("region") else "")
                    + (", **default**" if p["name"] == def_p else "")
                    + ")"
                    for p in projs
                )
                lines.append(f"- **GCP (`gcloud`)**: {p_desc}")
                lines.append(
                    "  - **Switching GCP Projects**: Always run **`use-gcloud <name>`** (or `use-gcloud --list`) instead of bare `gcloud config configurations activate`. `use-gcloud` switches both the `gcloud` active configuration **and** updates `GOOGLE_APPLICATION_CREDENTIALS` + `GOOGLE_CLOUD_PROJECT` persistently across subshells so Terraform/OpenTofu and GCP SDKs switch together."
                )
        if "aws" in svcs:
            aws = svcs["aws"]
            profs = ", ".join(f"`{p}`" + (" (**default**)" if p == aws.get("defaultProfile") else "") for p in (aws.get("profiles") or []))
            lines.append(f"- **AWS (`aws`)**: Profiles: {profs}")
            lines.append("  - **Switching AWS Profiles**: Run **`use-aws <profile>`** (or `use-aws --list`) to switch `AWS_PROFILE` in the current shell and persistently across subshells.")
        if "github" in svcs:
            gh = svcs["github"]
            gh_profs = gh.get("profiles") or []
            def_gh = gh.get("defaultProfile", "default")
            if len(gh_profs) > 1 or (len(gh_profs) == 1 and gh_profs[0].get("name") != "default"):
                p_desc = ", ".join(
                    f"`{p['name']}` (owner=`{p.get('owner') or p['name']}`, host=`{p.get('hostname', 'github.com')}`"
                    + (", **default**" if p["name"] == def_gh else "")
                    + ")"
                    for p in gh_profs
                )
                lines.append(f"- **GitHub CLI (`gh`)**: Fine-grained PAT profiles: {p_desc}")
                lines.append(
                    "  - **Switching GitHub Profiles / Resource Owners**: Because each fine-grained GitHub PAT is scoped to one Resource Owner (personal user or organization), run **`use-github <profile-or-owner>`** (or `use-github --list`) when switching between personal and organization repositories."
                )
            else:
                hosts = ", ".join(f"`{h}`" for h in (gh.get("hosts") or ["github.com"]))
                lines.append(f"- **GitHub CLI (`gh`)**: Authenticated for {hosts}.")
        if "git" in svcs:
            gt = svcs["git"]
            hosts = ", ".join(f"`{h}`" for h in (gt.get("hosts") or ["github.com"]))
            mode_str = "filtered root `ssh-agent` proxy (`SSH_AUTH_SOCK`)" if gt.get("mode") == "agent-proxy" else "`~/.ssh/wsl-agent-sandbox-git/`"
            lines.append(f"- **Git SSH (`git`)**: Configured for {hosts} via {mode_str}.")
        if "ssh" in svcs:
            sh_meta = svcs["ssh"]
            hosts = ", ".join(f"`{h}`" for h in (sh_meta.get("hosts") or []))
            lines.append(f"- **Remote SSH (`ssh`)**: Configured host aliases: {hosts or '(default key)'}.")
        for other in ("azure", "azureDevops", "kubectl", "jira", "upcloud", "gemini", "claude", "env", "files"):
            if other in svcs:
                s_meta = svcs[other] or {}
                flags = []
                if s_meta.get("proxyInject"):
                    flags.append("`proxyInject`")
                if s_meta.get("expiresAt"):
                    flags.append(f"TTL until `{s_meta['expiresAt']}`")
                else:
                    flags.append("no TTL")
                lines.append(f"- **`{other}`**: Seeded and active ({', '.join(flags)}).")

    lines.append("")
    lines.append("> **Tip**: For detailed multi-cloud switching workflows and sandbox troubleshooting, load the **`wsl-agent-sandbox`** skill (`~/.gemini/skills/wsl-agent-sandbox/SKILL.md` / `~/.claude/skills/wsl-agent-sandbox/SKILL.md`).")
    agent_ctx = summary.get("agentContext") or {}
    if agent_ctx.get("includePostureHints", True):
        high_cnt, med_cnt = _evaluate_posture_counts(summary)
        if high_cnt > 0 or med_cnt > 0:
            lines.append("")
            lines.append(
                f"> **Security Posture Notice**: `box-context --posture` detected "
                f"{high_cnt} high and {med_cnt} medium relaxation(s) "
                f"relative to the hardened baseline. Run `box-context --posture` to review risks and lockdown options."
            )
    return "\n".join(lines) + "\n"


def render_pointer_markdown(summary):
    agent = summary["agentUser"]
    lines = [
        "# wsl-agent-sandbox Environment",
        f"- Running inside `wsl-agent-sandbox` as non-root `{agent['name']}` (no `sudo`; `/mnt/c` disabled).",
        "- Run `box-context` (`box-context --json` / `box-context --posture`) or load the `wsl-agent-sandbox` skill (`~/.gemini/skills/wsl-agent-sandbox/SKILL.md` / `~/.claude/skills/wsl-agent-sandbox/SKILL.md` / `~/.codex/skills/wsl-agent-sandbox/SKILL.md` / `~/.config/opencode/skills/wsl-agent-sandbox/SKILL.md`) for active mounts, ports, profiles, and lockdown guidance.",
    ]
    agent_ctx = summary.get("agentContext") or {}
    if agent_ctx.get("includePostureHints", True):
        high_cnt, med_cnt = _evaluate_posture_counts(summary)
        if high_cnt > 0 or med_cnt > 0:
            lines.append(
                f"- **Posture notice**: {high_cnt} high / {med_cnt} medium baseline relaxation(s) active (`box-context --posture`)."
            )
    return "\n".join(lines) + "\n"


def render_skill_markdown(summary):
    body = render_context_markdown(summary)
    frontmatter = """---
name: wsl-agent-sandbox
description: Hardened WSL2 sandbox environment guide, active cloud/GitHub profiles (gcloud multi-project, AWS multi-profile, GitHub PAT profiles, Git/SSH, Kubernetes), profile switchers (use-gcloud, use-aws, use-github, box-context), shared mounts, network rules, Docker policy proxy constraints, and least-privilege security advisory. Activate whenever diagnosing sandbox restrictions or errors, advising on enabling/disabling settings in box.local.json or secrets.json, explaining security risks, auditing or locking down open permissions, switching GCP/AWS/GitHub profiles, or checking available credentials in this sandbox.
---

"""
    advisory = """
## 3. Advisory & Security Protocol

Follow this protocol whenever you hit a sandbox restriction or the user asks to enable a capability:

1. **Recognize blocks & diagnose first**: Do not retry blocked commands blindly or suggest bypassing isolation. Run `box-context --explain <topic>` (or `box-context --json`) to inspect the active policy and safest alternatives.
2. **Host-side changes only**: Sandbox policies cannot be changed from inside WSL. Instruct the user to edit `box.local.json` (then run `.\\box.ps1 apply`) or `secrets.json` (then run `.\\box.ps1 seed-secrets`) on the **Windows host**.
3. **Propose least-privilege first**: Always recommend the narrowest option (e.g., `network.allowedDomains` instead of `egressMode: "open"`, a specific `network.allowedHostPorts` entry instead of `blockHostAndLan: false`, `sharedFolders[].mode: "ro"` instead of `"rw"`).
4. **Disclose inherent security risks**: Before the user opens any setting, explicitly state the security risks reported by `box-context --explain <topic>` (exfiltration, host/LAN exposure, container escape, or direct secret access).
5. **Advise lockdown when done**: When finishing a task or spotting temporary relaxations, remind the user to run `box-context --posture` and close unused openings (or run `.\\box.ps1 clear-secrets` when seeded credentials are no longer needed).

## 4. Quick Error-to-Topic Triage

| Symptom / Error | Likely Boundary | Inspect With |
|---|---|---|
| Outbound HTTP/HTTPS `403` or DNS blocked | Egress allowlist (`network.egressMode`) | `box-context --explain network` |
| Timeout/refused to Windows host port (e.g. Ollama) or LAN | Host/LAN firewall (`network.blockHostAndLan`) | `box-context --explain network` |
| `docker-policy-proxy` `403` (bind mount, `--cap-add`, `--network host`, BuildKit, registry) | Docker policy proxy (`docker.*`) | `box-context --explain docker` |
| `/shared/<name>` read-only (`EROFS`) or missing host folder | Shared mounts (`sharedFolders`) | `box-context --explain sharedFolders` |
| `sudo` / `root` denied or `/mnt/c` unavailable | Non-root user & disabled interop (`agentUser`) | `box-context --explain agentUser` |
| Missing toolchain or `apt` package | Installed packages (`packages`) | `box-context --explain packages` |
| `credential-proxy` `403`/`502`, missing token, or expired TTL | Secret brokering / TTL (`secrets`) | `box-context --explain secrets` |
| OOM kill (`137`), CPU throttling, or `pids`/`tasks` limit | cgroup resource limits (`resources`) | `box-context --explain resources` |
"""
    workflows = """
## 5. Multi-Cloud & Multi-Project Switching Workflows

### Switching GCP Projects & Service Accounts (`use-gcloud`)
When multiple GCP projects with separate Service Accounts are seeded, each project has its own named `gcloud` configuration (`~/.config/gcloud/configurations/config_<name>`) and its own Service Account JSON key (`~/.config/wsl-agent-sandbox/keys/gcloud-<name>.json`).

- **Why `gcloud config configurations activate` alone is not enough**:
  Running `gcloud config configurations activate <name>` only changes the `gcloud` CLI's active config file; it leaves `GOOGLE_APPLICATION_CREDENTIALS` and `GOOGLE_CLOUD_PROJECT` pointing to the previous project's key file, causing OpenTofu/Terraform, Python/Node/Go GCP SDKs, and `google-auth` libraries to authenticate against the wrong GCP project.
- **Correct way to switch**:
  ```bash
  # List all available GCP configurations and see which one is active (*):
  use-gcloud --list

  # Switch active gcloud configuration AND update GOOGLE_APPLICATION_CREDENTIALS + GOOGLE_CLOUD_PROJECT persistently:
  use-gcloud <name-or-project-id>
  ```
- **One-off command against another GCP project without switching globally**:
  ```bash
  CLOUDSDK_ACTIVE_CONFIG_NAME=<name> \\
  GOOGLE_APPLICATION_CREDENTIALS="$HOME/.config/wsl-agent-sandbox/keys/gcloud-<name>.json" \\
  <command>
  ```

### Switching AWS Profiles (`use-aws`)
```bash
# List available AWS profiles:
use-aws --list

# Switch active AWS_PROFILE persistently across subshells:
use-aws <profile-name>
```

### Switching GitHub Fine-Grained PAT Profiles (`use-github`)
When separate fine-grained GitHub PATs are seeded for personal repositories and one or more GitHub Organizations (`github.profiles` in `secrets.json`):
```bash
# List available GitHub profiles and their Resource Owners (personal user or organization):
use-github --list

# Switch active GitHub profile (updates GH_TOKEN and ~/.config/gh/hosts.yml persistently across subshells):
use-github <profile-name-or-owner>
```

### Inspecting Live Sandbox State (`box-context`)
```bash
# Print human-readable markdown summary of mounts, ports, and seeded credentials:
box-context

# Print machine-readable JSON inventory (zero secrets):
box-context --json

# Explain a policy topic, its security risks, and least-privilege options:
box-context --explain <topic>

# Audit relaxed settings against the hardened baseline:
box-context --posture
```
"""
    return frontmatter + body + advisory + workflows


def merge_marker_block(existing_text, block_body):
    wrapped = f"{MARKER_BEGIN}\n{block_body.rstrip()}\n{MARKER_END}\n"
    if not existing_text or not existing_text.strip():
        return wrapped
    if MARKER_BEGIN in existing_text and MARKER_END in existing_text:
        start_idx = existing_text.index(MARKER_BEGIN)
        end_idx = existing_text.index(MARKER_END) + len(MARKER_END)
        if end_idx < len(existing_text) and existing_text[end_idx] == "\n":
            end_idx += 1
        return existing_text[:start_idx] + wrapped + existing_text[end_idx:]
    return existing_text.rstrip() + "\n\n" + wrapped


def strip_marker_block(existing_text):
    if not existing_text:
        return ""
    if MARKER_BEGIN not in existing_text or MARKER_END not in existing_text:
        return existing_text
    start_idx = existing_text.index(MARKER_BEGIN)
    end_idx = existing_text.index(MARKER_END) + len(MARKER_END)
    if end_idx < len(existing_text) and existing_text[end_idx] == "\n":
        end_idx += 1
    before = existing_text[:start_idx]
    after = existing_text[end_idx:]
    if not before.strip() and not after.strip():
        return ""
    if not after.strip():
        return before.rstrip("\n") + "\n"
    if before.endswith("\n\n") and after.startswith("\n"):
        return before[:-1] + after
    return before + after


def _split_rel_parts_within(path, root_dir):
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError(f"Invalid path under {root_dir}: {path!r}")
    norm_root = os.path.normpath(root_dir)
    norm_path = os.path.normpath(path)
    rel = os.path.relpath(norm_path, norm_root)
    if rel == "..":
        raise ValueError(f"Refusing path outside {root_dir}: {path}")
    if rel.startswith(".." + os.sep) or os.path.isabs(rel):
        raise ValueError(f"Refusing path outside {root_dir}: {path}")
    if rel == ".":
        return []
    parts = [p for p in rel.split(os.sep) if p and p != "."]
    if any(p == ".." for p in parts):
        raise ValueError(f"Refusing path traversal outside {root_dir}: {path}")
    return parts


def _open_dir_fd_nofollow(root_dir, target_dir, create=False, dir_mode=0o755, uid=None, gid=None):
    """Open target_dir inside root_dir via O_NOFOLLOW | O_DIRECTORY dirfd traversal."""
    parts = _split_rel_parts_within(target_dir, root_dir)
    dir_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
    try:
        cur_fd = os.open(os.path.normpath(root_dir), dir_flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"Refusing symlink or non-directory root {root_dir}") from exc
        raise

    try:
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise ValueError(f"Root path is not a directory: {root_dir}")
        for i, part in enumerate(parts):
            is_last = (i == len(parts) - 1)
            d_mode = dir_mode if is_last else 0o755
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, d_mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise ValueError(f"Refusing symlink or non-directory '{part}' under {root_dir}") from exc
                    raise
                if uid is not None and gid is not None:
                    os.fchown(next_fd, uid, gid)
                os.fchmod(next_fd, d_mode)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"Refusing symlink or non-directory '{part}' under {root_dir}") from exc
                raise
            else:
                if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                    os.close(next_fd)
                    raise ValueError(f"Refusing non-directory '{part}' under {root_dir}")
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def read_owned_file_nofollow(path, root_Limit, max_bytes=2097152):
    """Read UTF-8 text from a regular file inside root_Limit without following symlinks."""
    parts = _split_rel_parts_within(path, root_Limit)
    if not parts:
        raise ValueError(f"Refusing to read directory root as file: {path}")
    parent = os.path.dirname(os.path.normpath(path))
    leaf = parts[-1]

    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd):
        if os.path.islink(path):
            raise ValueError(f"Refusing symlink while reading {path}")
        if not os.path.isfile(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            return f.read(max_bytes)

    try:
        parent_fd = _open_dir_fd_nofollow(root_Limit, parent, create=False)
    except FileNotFoundError:
        return None

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            fd = os.open(leaf, open_flags, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink while reading {path}") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular file while reading {path}")
            with os.fdopen(fd, "r", encoding="utf-8") as f:
                fd = None
                content = f.read(max_bytes + 1)
                if len(content) > max_bytes:
                    raise ValueError(f"File exceeds {max_bytes} bytes: {path}")
                return content
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    finally:
        os.close(parent_fd)


def _remove_agent_file_safe(path, root_Limit):
    """Remove a regular file inside root_Limit without following symlinks. Returns True if removed."""
    parts = _split_rel_parts_within(path, root_Limit)
    if not parts:
        raise ValueError(f"Refusing to remove directory root: {path}")
    parent = os.path.dirname(os.path.normpath(path))
    leaf = parts[-1]

    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd):
        if os.path.islink(path):
            raise ValueError(f"Refusing symlink while removing {path}")
        if not os.path.exists(path):
            return False
        if not os.path.isfile(path):
            raise ValueError(f"Refusing non-regular file while removing {path}")
        os.unlink(path)
        return True

    try:
        parent_fd = _open_dir_fd_nofollow(root_Limit, parent, create=False)
    except FileNotFoundError:
        return False

    try:
        try:
            st = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing symlink or non-regular file while removing {path}")
        os.unlink(leaf, dir_fd=parent_fd)
        return True
    finally:
        os.close(parent_fd)


def write_owned_file(path, content, uid, gid, mode=0o644, dir_mode=0o755, root_Limit=None):
    parent = os.path.dirname(os.path.normpath(path))
    if root_Limit and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd:
        parts = _split_rel_parts_within(path, root_Limit)
        if not parts:
            raise ValueError(f"Refusing to write directory root as file: {path}")
        leaf = parts[-1]
        parent_fd = _open_dir_fd_nofollow(root_Limit, parent, create=True, dir_mode=dir_mode, uid=uid, gid=gid)
        fd = None
        tmp_name = None
        try:
            try:
                st = os.lstat(leaf, dir_fd=parent_fd)
                if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):
                    raise ValueError(f"Refusing to write through symlink or directory at {path}")
            except FileNotFoundError:
                pass

            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            for attempt in range(16):
                candidate = f".box-ctx-{os.getpid()}-{attempt}-{int(time.time() * 1000000)}.tmp"
                try:
                    fd = os.open(candidate, open_flags, mode, dir_fd=parent_fd)
                    tmp_name = candidate
                    break
                except FileExistsError:
                    continue
            if fd is None:
                raise RuntimeError(f"Failed creating unique temp file under {parent}")

            try:
                os.fchmod(fd, mode)
                if uid is not None and gid is not None:
                    os.fchown(fd, uid, gid)
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                    fd = None
                    f.write(content)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            except Exception:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                if tmp_name is not None:
                    try:
                        os.unlink(tmp_name, dir_fd=parent_fd)
                    except OSError:
                        pass
                raise
        finally:
            os.close(parent_fd)
        return

    if root_Limit:
        _split_rel_parts_within(path, root_Limit)
        if os.path.islink(path):
            raise ValueError(f"Refusing to write through symlink at {path}")
    os.makedirs(parent, mode=dir_mode, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".box-ctx-", dir=parent)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        if uid is not None and gid is not None and hasattr(os, "fchown"):
            os.fchown(fd, uid, gid)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def sync_all(policy_path, agent_home_override="", bin_dir="/usr/local/bin", state_file_override=""):
    with open(policy_path, "r", encoding="utf-8") as f:
        policy = json.load(f)

    agent_user = policy.get("agentUser") or {}
    agent_name = agent_user.get("name", "agent")
    agent_uid = int(agent_user.get("uid", 26040)) if hasattr(os, "chown") else None
    agent_gid = int(agent_user.get("gid", 26040)) if hasattr(os, "chown") else None
    agent_home = agent_home_override or f"/home/{agent_name}"

    if not os.path.isdir(agent_home):
        return

    state_dir = os.path.join(agent_home, ".config", "wsl-agent-sandbox")
    state_file = state_file_override or os.environ.get("BOX_SECRETS_STATE_FILE", "/etc/wsl-agent-sandbox/seeded-services.json")
    seeded_state = {"services": {}}
    if os.path.islink(state_file):
        raise ValueError(f"Refusing symlink at authoritative state file: {state_file}")
    if os.path.isfile(state_file):
        try:
            with open(state_file, "r", encoding="utf-8") as f:
                seeded_state = json.load(f)
        except Exception:
            seeded_state = {"services": {}}

    # 1. Install helper CLIs into bin_dir if writable/requested
    if bin_dir:
        root_uid = 0 if hasattr(os, "chown") and os.geteuid() == 0 else None
        root_gid = 0 if hasattr(os, "chown") and os.geteuid() == 0 else None
        for bname, bcontent in (
            ("use-gcloud", USE_GCLOUD_SCRIPT),
            ("use-aws", USE_AWS_SCRIPT),
            ("use-github", USE_GITHUB_SCRIPT),
            ("box-context", render_box_context_script()),
        ):
            bpath = os.path.join(bin_dir, bname)
            write_owned_file(bpath, bcontent, root_uid, root_gid, mode=0o755, dir_mode=0o755)

    # 2. Build context summary & markdown
    summary = build_context_summary(policy, seeded_state)
    summary["updatedAt"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    context_md = render_context_markdown(summary)
    skill_md = render_skill_markdown(summary)

    write_owned_file(
        os.path.join(state_dir, "context-summary.json"),
        json.dumps(summary, indent=2) + "\n",
        agent_uid,
        agent_gid,
        mode=0o600,
        dir_mode=0o700,
        root_Limit=agent_home,
    )
    write_owned_file(
        os.path.join(state_dir, "SANDBOX_CONTEXT.md"),
        context_md,
        agent_uid,
        agent_gid,
        mode=0o644,
        dir_mode=0o700,
        root_Limit=agent_home,
    )

    # 3. Handle global agent instruction files & SKILL.md according to agentContext.instructionSyncMode
    sync_mode = (summary.get("agentContext") or {}).get("instructionSyncMode", "none")

    md_targets = [
        os.path.join(agent_home, ".gemini", "GEMINI.md"),
        os.path.join(agent_home, ".claude", "CLAUDE.md"),
        os.path.join(agent_home, ".codex", "AGENTS.md"),
        os.path.join(agent_home, ".config", "opencode", "AGENTS.md"),
    ]
    skill_targets = [
        os.path.join(agent_home, ".gemini", "skills", "wsl-agent-sandbox", "SKILL.md"),
        os.path.join(agent_home, ".claude", "skills", "wsl-agent-sandbox", "SKILL.md"),
        os.path.join(agent_home, ".codex", "skills", "wsl-agent-sandbox", "SKILL.md"),
        os.path.join(agent_home, ".config", "opencode", "skills", "wsl-agent-sandbox", "SKILL.md"),
    ]

    if sync_mode in ("none", "skill-only"):
        for target in md_targets:
            try:
                existing = read_owned_file_nofollow(target, root_Limit=agent_home)
                if existing is None:
                    continue
                stripped = strip_marker_block(existing)
                if stripped == existing:
                    continue
                if stripped == "":
                    _remove_agent_file_safe(target, root_Limit=agent_home)
                else:
                    write_owned_file(target, stripped, agent_uid, agent_gid, mode=0o644, dir_mode=0o755, root_Limit=agent_home)
            except (ValueError, PermissionError, OSError) as exc:
                print(f"box-sync-context: warning: skipping {target}: {exc}", file=sys.stderr)
    else:
        block_md = render_pointer_markdown(summary) if sync_mode == "pointer" else context_md
        for target in md_targets:
            try:
                existing = read_owned_file_nofollow(target, root_Limit=agent_home) or ""
                merged = merge_marker_block(existing, block_md)
                write_owned_file(target, merged, agent_uid, agent_gid, mode=0o644, dir_mode=0o755, root_Limit=agent_home)
            except (ValueError, PermissionError, OSError) as exc:
                print(f"box-sync-context: warning: skipping {target}: {exc}", file=sys.stderr)

    if sync_mode == "none":
        for starget in skill_targets:
            try:
                if _remove_agent_file_safe(starget, root_Limit=agent_home):
                    try:
                        os.rmdir(os.path.dirname(starget))
                    except OSError:
                        pass
            except (ValueError, PermissionError, OSError) as exc:
                print(f"box-sync-context: warning: skipping {starget}: {exc}", file=sys.stderr)
    else:
        for starget in skill_targets:
            try:
                write_owned_file(starget, skill_md, agent_uid, agent_gid, mode=0o644, dir_mode=0o755, root_Limit=agent_home)
            except (ValueError, PermissionError, OSError) as exc:
                print(f"box-sync-context: warning: skipping {starget}: {exc}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="Sync wsl-agent-sandbox agent instructions, SKILL.md, and profile switchers")
    parser.add_argument("--policy", default="/etc/wsl-agent-sandbox/policy.json")
    parser.add_argument("--agent-home", default="")
    parser.add_argument("--bin-dir", default="/usr/local/bin")
    args = parser.parse_args()
    if not os.path.isfile(args.policy):
        print(f"[box-sync-context] ERROR: Policy file not found: {args.policy}", file=sys.stderr)
        return 1
    sync_all(args.policy, agent_home_override=args.agent_home, bin_dir=args.bin_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
