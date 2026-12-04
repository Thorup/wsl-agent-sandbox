import ast
import configparser
import glob
import json
import os
import re
import unittest

try:
    import jsonschema
except ImportError:
    jsonschema = None

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestRepoContracts(unittest.TestCase):
    def test_tool_installer_parity(self):
        with open(os.path.join(REPO_ROOT, "box.schema.json"), encoding="utf-8") as f:
            schema = json.load(f)
        with open(os.path.join(REPO_ROOT, "box.json"), encoding="utf-8") as f:
            box_cfg = json.load(f)
        with open(os.path.join(REPO_ROOT, "box.example.json"), encoding="utf-8") as f:
            box_example = json.load(f)
        with open(os.path.join(REPO_ROOT, "scripts", "linux", "install-tools.sh"), encoding="utf-8") as f:
            install_sh = f.read()
        with open(os.path.join(REPO_ROOT, "scripts", "linux", "upgrade-tools.sh"), encoding="utf-8") as f:
            upgrade_sh = f.read()
        with open(os.path.join(REPO_ROOT, "scripts", "linux", "box-hardening.sh"), encoding="utf-8") as f:
            hardening_sh = f.read()

        schema_pkg_props = schema["properties"]["packages"]["properties"]
        schema_install_keys = {k for k in schema_pkg_props if k.startswith("install")}
        box_install_keys = {k for k in box_cfg["packages"] if k.startswith("install")}
        example_install_keys = {k for k in box_example["packages"] if k.startswith("install")}
        install_sh_keys = set(re.findall(r'\bflag\s+(install[A-Za-z0-9_]+)\b', install_sh))

        self.assertTrue(schema_install_keys, "Expected install* properties in box.schema.json")
        self.assertEqual(
            schema_install_keys,
            box_install_keys,
            "install* keys in box.schema.json and box.json must match",
        )
        self.assertEqual(
            schema_install_keys,
            example_install_keys,
            "install* keys in box.schema.json and box.example.json must match",
        )
        self.assertEqual(
            schema_install_keys,
            install_sh_keys,
            "Every install* key in box.schema.json must be read via flag() in scripts/linux/install-tools.sh",
        )
        for key in sorted(schema_install_keys):
            self.assertIn(
                f'pkgs.get("{key}"',
                hardening_sh,
                f"Expected {key} to be checked in scripts/linux/box-hardening.sh expected_tools",
            )

        apt_managed_keys = {
            "installDockerCli",
            "installNodeLts",
            "installGcloudCli",
            "installAzureCli",
            "installGithubCli",
            "installOpenTofu",
            "installTerraform",
        }
        upgrade_markers = {
            "installUv": "uv self update",
            "installPnpm": "pnpm@latest",
            "installGeminiCli": "@google/gemini-cli",
            "installClaudeCode": "@anthropic-ai/claude-code",
            "installCodexCli": "@openai/codex",
            "installOpenCode": "opencode-ai",
            "installAider": "uv tool upgrade aider-chat",
            "installKubectl": "command -v kubectl",
            "installAwsCli": "upgrade_aws_cli",
            "installAzureDevopsCli": "az extension update --name azure-devops",
            "installJiraCli": "command -v jira",
            "installUpctl": "command -v upctl",
            "installDotnetSdk": "upgrade_dotnet_toolchains",
            "installRust": "rustup\" update",
            "installHelm": "command -v helm",
            "installPlaywrightChromium": "playwright install chromium",
            "installPlaywrightFirefox": "playwright install firefox",
        }
        self.assertEqual(
            schema_install_keys,
            apt_managed_keys | set(upgrade_markers.keys()),
            "Every install* flag must be mapped to either apt-get upgrade or an explicit upgrade handler",
        )
        self.assertIn("apt-get upgrade", upgrade_sh)
        for key, marker in sorted(upgrade_markers.items()):
            self.assertIn(
                marker,
                upgrade_sh,
                f"Expected {key} upgrade marker {marker!r} in scripts/linux/upgrade-tools.sh",
            )

        # Script fallback defaults must match box.json defaults (no stale True fallbacks)
        for key, default_val in re.findall(r'\bflag\s+(install[A-Za-z0-9_]+)\s+(True|False)\b', install_sh):
            expected_py = "True" if box_cfg["packages"].get(key) else "False"
            self.assertEqual(
                default_val,
                expected_py,
                f"install-tools.sh fallback for {key} ({default_val}) diverges from box.json ({expected_py})",
            )
        for key, default_val in re.findall(r'pkgs\.get\("(install[A-Za-z0-9_]+)",\s*(True|False)\)', hardening_sh):
            expected_py = "True" if box_cfg["packages"].get(key) else "False"
            self.assertEqual(
                default_val,
                expected_py,
                f"box-hardening.sh fallback for {key} ({default_val}) diverges from box.json ({expected_py})",
            )

        # Docs must not claim opt-in tools are pre-installed by default
        with open(os.path.join(REPO_ROOT, "README.md"), encoding="utf-8") as f:
            readme_md = f.read()
        with open(os.path.join(REPO_ROOT, "docs", "getting-started.md"), encoding="utf-8") as f:
            getting_started_md = f.read()
        if not box_cfg["packages"].get("installGeminiCli", False):
            self.assertNotRegex(getting_started_md, r"Gemini CLI.*pre-installed by default")
        if not box_cfg["packages"].get("installClaudeCode", False):
            self.assertNotRegex(getting_started_md, r"Claude Code.*pre-installed by default")
        if not any(bool(v) for k, v in box_cfg["packages"].items() if k.startswith("install")):
            self.assertNotRegex(readme_md, r"(?i)ready out of the box")

    def test_box_example_validates_against_schema_and_safe_binds(self):
        if jsonschema is None:
            if os.environ.get("WSL_BOX_ALLOW_NO_JSONSCHEMA") == "1":
                self.skipTest("jsonschema package not installed (WSL_BOX_ALLOW_NO_JSONSCHEMA=1)")
            self.fail(
                "jsonschema package is required (install via 'pip install jsonschema', "
                "or set WSL_BOX_ALLOW_NO_JSONSCHEMA=1 for minimal environments)"
            )
        with open(os.path.join(REPO_ROOT, "box.schema.json"), encoding="utf-8") as f:
            schema = json.load(f)
        with open(os.path.join(REPO_ROOT, "box.example.json"), encoding="utf-8") as f:
            example = json.load(f)
        jsonschema.validate(instance=example, schema=schema)
        for prefix in example.get("docker", {}).get("allowBindPrefixes", []):
            self.assertFalse(
                prefix == "/shared" or prefix.startswith("/shared/"),
                f"box.example.json docker.allowBindPrefixes must not include /shared prefix: {prefix!r}",
            )

    def test_embedded_python_heredocs_compile(self):
        heredoc_re = re.compile(r"<<'PYEOF'\n(.*?)\nPYEOF\b", re.DOTALL)
        checked = 0
        for sh_path in sorted(glob.glob(os.path.join(REPO_ROOT, "scripts", "linux", "*.sh"))):
            with open(sh_path, encoding="utf-8") as f:
                content = f.read()
            for idx, match in enumerate(heredoc_re.finditer(content), start=1):
                code = match.group(1)
                try:
                    ast.parse(code, filename=f"{os.path.basename(sh_path)}#PYEOF-{idx}")
                except SyntaxError as exc:
                    self.fail(f"SyntaxError in embedded Python heredoc #{idx} of {sh_path}: {exc}")
                checked += 1
        self.assertGreaterEqual(checked, 2, "Expected at least 2 embedded Python heredocs in scripts/linux/*.sh")

    def test_systemd_units_valid_and_paths_installed(self):
        with open(os.path.join(REPO_ROOT, "box.ps1"), encoding="utf-8") as f:
            box_ps1 = f.read()
        with open(os.path.join(REPO_ROOT, "scripts", "linux", "provision.sh"), encoding="utf-8") as f:
            provision_sh = f.read()
        installer_sources = box_ps1 + "\n" + provision_sh

        unit_files = sorted(glob.glob(os.path.join(REPO_ROOT, "systemd", "*.service")))
        self.assertTrue(unit_files, "Expected systemd/*.service files")

        for unit_path in unit_files:
            with open(unit_path, encoding="utf-8") as f:
                raw = f.read()
            # Collapse systemd line continuations before INI parsing
            collapsed = re.sub(r"\\\r?\n\s*", " ", raw)
            parser = configparser.ConfigParser(interpolation=None, strict=False)
            parser.read_string(collapsed)
            for section in ("Unit", "Service", "Install"):
                self.assertTrue(
                    parser.has_section(section),
                    f"{os.path.basename(unit_path)} missing [{section}] section",
                )
            exec_start = parser.get("Service", "ExecStart", fallback="").strip()
            self.assertTrue(exec_start, f"{os.path.basename(unit_path)} missing ExecStart")
            exec_start_pre = parser.get("Service", "ExecStartPre", fallback="").strip()
            local_paths = re.findall(r"(/usr/local/[A-Za-z0-9._/-]+)", exec_start + "\n" + exec_start_pre)
            self.assertTrue(local_paths, f"{os.path.basename(unit_path)} ExecStart has no /usr/local/* target")
            for p in local_paths:
                self.assertIn(
                    p,
                    installer_sources,
                    f"Path {p} referenced in {os.path.basename(unit_path)} is not installed by box.ps1 or provision.sh",
                )
            protect_system = parser.get("Service", "ProtectSystem", fallback="").strip().lower()
            if protect_system == "strict":
                rw_paths = parser.get("Service", "ReadWritePaths", fallback="").split()
                runtime_dir = parser.get("Service", "RuntimeDirectory", fallback="").strip()
                for rw in rw_paths:
                    if rw.startswith("/run/") and not runtime_dir:
                        self.fail(
                            f"{os.path.basename(unit_path)} uses bare ReadWritePaths={rw} under ProtectSystem=strict without RuntimeDirectory= or '-' prefix"
                        )

    def test_boot_ttl_sweep_unit_decoupled_from_hardening(self):
        with open(os.path.join(REPO_ROOT, "scripts", "linux", "box-hardening.sh"), encoding="utf-8") as f:
            hardening_sh = f.read()
        self.assertNotIn("--sweep-expired", hardening_sh)

        unit_path = os.path.join(REPO_ROOT, "systemd", "box-ttl-sweep.service")
        self.assertTrue(os.path.isfile(unit_path), "Missing systemd/box-ttl-sweep.service")
        with open(unit_path, "rb") as f:
            raw_bytes = f.read()
        self.assertNotIn(b"\r\n", raw_bytes, "systemd/box-ttl-sweep.service must use LF line endings")

        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.read_string(raw_bytes.decode("utf-8"))
        after_tokens = parser.get("Unit", "After", fallback="").split()
        before_tokens = parser.get("Unit", "Before", fallback="").split()
        self.assertIn("box-hardening.service", after_tokens)
        self.assertNotIn("multi-user.target", after_tokens)
        self.assertNotIn("systemd-user-sessions.service", before_tokens)
        self.assertNotIn("box-hardening.service", before_tokens)
        self.assertEqual(
            parser.get("Service", "ExecStart", fallback="").strip(),
            "/usr/local/sbin/box-seed-secrets.sh --sweep-expired",
        )

        for rel_path in (
            "box.ps1",
            os.path.join("scripts", "linux", "provision.sh"),
            os.path.join("scripts", "linux", "apply-policy.sh"),
        ):
            with open(os.path.join(REPO_ROOT, rel_path), encoding="utf-8") as f:
                self.assertIn("box-ttl-sweep.service", f.read(), f"Expected box-ttl-sweep.service in {rel_path}")

    def test_docker_policy_compiler_matches_go_struct(self):
        with open(os.path.join(REPO_ROOT, "scripts", "linux", "box-hardening.sh"), encoding="utf-8") as f:
            hardening_sh = f.read()
        with open(os.path.join(REPO_ROOT, "docker-policy-proxy", "policy.go"), encoding="utf-8") as f:
            policy_go = f.read()

        # Extract Policy struct block in policy.go
        struct_match = re.search(r"type Policy struct \{(.*?)\n\}", policy_go, re.DOTALL)
        self.assertIsNotNone(struct_match, "Could not locate 'type Policy struct' in policy.go")
        go_json_tags = {
            tag.split(",")[0]
            for tag in re.findall(r'`json:"([^"]+)"`', struct_match.group(1))
            if tag != "-"
        }

        # Extract compiled_docker_policy dict keys + dynamic assignments in box-hardening.sh
        dict_match = re.search(r"compiled_docker_policy\s*=\s*\{(.*?)\n\}", hardening_sh, re.DOTALL)
        self.assertIsNotNone(dict_match, "Could not locate compiled_docker_policy in box-hardening.sh")
        py_keys = set(re.findall(r'"([A-Za-z0-9_]+)"\s*:', dict_match.group(1)))
        py_keys.update(re.findall(r'compiled_docker_policy\["([A-Za-z0-9_]+)"\]\s*=', hardening_sh))

        self.assertTrue(py_keys, "Expected keys in compiled_docker_policy")
        unknown_to_go = py_keys - go_json_tags
        self.assertEqual(
            unknown_to_go,
            set(),
            f"Keys emitted by box-hardening.sh not found in Go Policy struct: {sorted(unknown_to_go)}",
        )

    def test_cli_and_packaging_contracts(self):
        with open(os.path.join(REPO_ROOT, "box.ps1"), encoding="utf-8") as f:
            box_ps1 = f.read()

        # ValidateSet commands in box.ps1
        vs_match = re.search(r"\[ValidateSet\(([^)]+)\)\]\s*\[string\]\$Command", box_ps1)
        self.assertIsNotNone(vs_match, "Could not locate $Command ValidateSet in box.ps1")
        commands = re.findall(r"'([^']+)'", vs_match.group(1))
        self.assertTrue(commands, "Expected commands in box.ps1 ValidateSet")

        usage_match = re.search(r"function Show-Usage\s*\{(.*?)\n\}", box_ps1, re.DOTALL)
        self.assertIsNotNone(usage_match, "Could not locate Show-Usage in box.ps1")
        usage_text = usage_match.group(1)
        for cmd in commands:
            if cmd == "help":
                continue
            self.assertRegex(
                usage_text,
                rf"\b{re.escape(cmd)}\b",
                f"Command '{cmd}' in box.ps1 ValidateSet is missing from Show-Usage",
            )

        # Scoop manifest bin targets exist
        scoop_path = os.path.join(REPO_ROOT, "packaging", "scoop", "wsl-agent-sandbox.json")
        with open(scoop_path, encoding="utf-8") as f:
            scoop = json.load(f)
        for entry in scoop.get("bin", []):
            target = entry[0] if isinstance(entry, list) else entry
            self.assertTrue(
                os.path.isfile(os.path.join(REPO_ROOT, target)),
                f"Scoop manifest bin target does not exist: {target}",
            )

        # Release workflow includes assets, docs, and rendered Scoop manifest
        release_yml_path = os.path.join(REPO_ROOT, ".github", "workflows", "release.yml")
        with open(release_yml_path, encoding="utf-8") as f:
            release_yml = f.read()
        cp_match = re.search(r"cp -r\s+(.*?)\"dist/\$\{PKG_NAME\}/\"", release_yml, re.DOTALL)
        self.assertIsNotNone(cp_match, "Could not locate cp -r archive step in .github/workflows/release.yml")
        cp_items = set(re.findall(r"[A-Za-z0-9_.-]+", cp_match.group(1).replace("\\\n", " ")))
        for required_entry in (
            "box.json",
            "box.example.json",
            "box.schema.json",
            "secrets.schema.json",
            "assets",
            "docs",
            "scripts",
            "systemd",
            "packaging",
        ):
            self.assertIn(
                required_entry,
                cp_items,
                f"Expected '{required_entry}' in release.yml cp -r archive list",
            )
        self.assertIn(
            "dist/wsl-agent-sandbox.json",
            release_yml,
            "Expected release.yml to render and upload dist/wsl-agent-sandbox.json",
        )

        gitattributes_path = os.path.join(REPO_ROOT, ".gitattributes")
        with open(gitattributes_path, encoding="utf-8") as f:
            gitattributes = f.read()
        self.assertIn("*.py text eol=lf", gitattributes, "Expected .gitattributes to enforce LF for *.py")

        # Documentation parity: every non-help box.ps1 command is in docs/cli-reference.md,
        # every install* toggle in box.schema.json is in docs/configuration.md, and README counts match.
        with open(os.path.join(REPO_ROOT, "docs", "cli-reference.md"), encoding="utf-8") as f:
            cli_ref = f.read()
        non_help_commands = [cmd for cmd in commands if cmd != "help"]
        for cmd in non_help_commands:
            self.assertRegex(
                cli_ref,
                rf"`\.\\box\.ps1\s+{re.escape(cmd)}\b|`[^`]*\b{re.escape(cmd)}\b",
                f"Command '{cmd}' in box.ps1 ValidateSet is missing from docs/cli-reference.md",
            )

        with open(os.path.join(REPO_ROOT, "box.schema.json"), encoding="utf-8") as f:
            schema_install_keys = {
                k for k in json.load(f)["properties"]["packages"]["properties"] if k.startswith("install")
            }
        with open(os.path.join(REPO_ROOT, "docs", "configuration.md"), encoding="utf-8") as f:
            config_md = f.read()
        for key in sorted(schema_install_keys):
            self.assertIn(
                f"`{key}`",
                config_md,
                f"Installer toggle '{key}' in box.schema.json is missing from docs/configuration.md",
            )

        with open(os.path.join(REPO_ROOT, "README.md"), encoding="utf-8") as f:
            readme_md = f.read()
        for m in re.finditer(r"(\d+)\s+built-in tool toggles", readme_md):
            self.assertEqual(
                int(m.group(1)),
                len(schema_install_keys),
                f"README.md reports {m.group(1)} built-in tool toggles, expected {len(schema_install_keys)}",
            )
        for m in re.finditer(r"(\d+)-command reference", readme_md):
            self.assertEqual(
                int(m.group(1)),
                len(non_help_commands),
                f"README.md reports {m.group(1)}-command reference, expected {len(non_help_commands)}",
            )

    def test_npm_and_pnpm_user_env_configured_for_non_root(self):
        with open(os.path.join(REPO_ROOT, "scripts/linux/apply-policy.sh"), encoding="utf-8") as f:
            apply_content = f.read()
        self.assertIn("$HOME/.local/share/pnpm", apply_content, "apply-policy.sh missing $HOME/.local/share/pnpm in PATH")
        self.assertIn('export NPM_CONFIG_PREFIX="$HOME/.npm-global"', apply_content, "apply-policy.sh missing NPM_CONFIG_PREFIX")
        self.assertIn('export PNPM_HOME="$HOME/.local/share/pnpm"', apply_content, "apply-policy.sh missing PNPM_HOME")
        self.assertIn('if [ "$(id -u)" -ne 0 ]; then', apply_content, "apply-policy.sh must scope NPM_CONFIG_PREFIX/PNPM_HOME to non-root")

        with open(os.path.join(REPO_ROOT, "scripts/linux/provision.sh"), encoding="utf-8") as f:
            provision_content = f.read()
        if "--render-env-only" not in provision_content:
            self.assertIn("$HOME/.local/share/pnpm", provision_content, "provision.sh missing $HOME/.local/share/pnpm in PATH")
            self.assertIn('export NPM_CONFIG_PREFIX="$HOME/.npm-global"', provision_content, "provision.sh missing NPM_CONFIG_PREFIX")
            self.assertIn('export PNPM_HOME="$HOME/.local/share/pnpm"', provision_content, "provision.sh missing PNPM_HOME")
            self.assertIn('if [ "$(id -u)" -ne 0 ]; then', provision_content, "provision.sh must scope NPM_CONFIG_PREFIX/PNPM_HOME to non-root")

    def test_hardening_and_audit_contracts(self):
        with open(os.path.join(REPO_ROOT, "scripts", "linux", "box-hardening.sh"), encoding="utf-8") as f:
            hardening_sh = f.read()
        with open(os.path.join(REPO_ROOT, "scripts", "linux", "provision.sh"), encoding="utf-8") as f:
            provision_sh = f.read()
        with open(os.path.join(REPO_ROOT, "box.ps1"), encoding="utf-8") as f:
            box_ps1 = f.read()

        # allowlist mode must use drop_action (so log_and_drop is used when logDrops=true)
        allowlist_match = re.search(
            r'if egress_mode == "allowlist"(?:\s+and\s+not\s+maintenance_egress_open)?:\s*\n(?:[^\n]*#[^\n]*\n)*\s*lines\.append\(([^)]+)\)',
            hardening_sh,
        )
        self.assertIsNotNone(allowlist_match, "Could not locate egress_mode == 'allowlist' drop rule in box-hardening.sh")
        self.assertIn("drop_action", allowlist_match.group(1))

        # Both box-hardening.sh and provision.sh must enforce dpkg-statoverride for sudo/sudo-rs
        for name, content in (("box-hardening.sh", hardening_sh), ("provision.sh", provision_sh)):
            self.assertIn("dpkg-statoverride", content, f"{name} missing dpkg-statoverride sudo hardening")
            self.assertIn("/usr/lib/cargo/bin/sudo", content, f"{name} missing sudo-rs path in sudo hardening")

        # Invoke-AuditLogs must cover all root security daemons and TTL units
        audit_match = re.search(r"function Invoke-AuditLogs\s*\{(.*?)\n\}", box_ps1, re.DOTALL)
        self.assertIsNotNone(audit_match, "Could not locate Invoke-AuditLogs in box.ps1")
        audit_body = audit_match.group(1)
        for unit in (
            "egress-proxy.service",
            "credential-proxy.service",
            "ssh-agent-proxy.service",
            "wsl-box-ttl-*.service",
        ):
            self.assertIn(unit, audit_body, f"Invoke-AuditLogs missing {unit}")

        # Invoke-Verify must sync host_ips.txt via Sync-HostIpsIfChanged (never raw Copy-TextToWsl)
        verify_match = re.search(r"function Invoke-Verify\s*\{(.*?)\n\}", box_ps1, re.DOTALL)
        self.assertIsNotNone(verify_match, "Could not locate Invoke-Verify in box.ps1")
        verify_body = verify_match.group(1)
        self.assertIn(
            "Sync-HostIpsIfChanged",
            verify_body,
            "Invoke-Verify must call Sync-HostIpsIfChanged to keep nftables and NO_PROXY in sync",
        )
        self.assertNotRegex(
            verify_body,
            r"Copy-TextToWsl[^\n]*host_ips\.txt",
            "Invoke-Verify must not write host_ips.txt directly via Copy-TextToWsl",
        )
        self.assertIn(
            "MISSING_NC",
            verify_body,
            "Invoke-Verify mirrored loopback check must fail closed when nc is missing",
        )

        # Invoke-Status and Invoke-Doctor must surface /run/box-root/mount-errors
        for fn_name in ("Invoke-Status", "Invoke-Doctor"):
            fn_match = re.search(rf"function {fn_name}\s*\{{(.*?)\n\}}", box_ps1, re.DOTALL)
            self.assertIsNotNone(fn_match, f"Could not locate {fn_name} in box.ps1")
            self.assertIn(
                "/run/box-root/mount-errors",
                fn_match.group(1),
                f"{fn_name} must surface /run/box-root/mount-errors",
            )

        # Static /etc/resolv.conf + generateResolvConf=false resilience contracts (#240)
        self.assertRegex(
            provision_sh,
            r"\[network\]\s*\n\s*generateResolvConf\s*=\s*false",
            "provision.sh must disable WSL resolv.conf regeneration in /etc/wsl.conf",
        )
        self.assertNotRegex(
            hardening_sh,
            r"mount\s+--bind[^\n]*resolv\.conf",
            "box-hardening.sh must not bind-mount /etc/resolv.conf",
        )
        apply_match = re.search(r"function Invoke-Apply\s*\{(.*?)\n\}", box_ps1, re.DOTALL)
        self.assertIsNotNone(apply_match, "Could not locate Invoke-Apply in box.ps1")
        apply_body = apply_match.group(1)
        self.assertIn("/etc/wsl.conf", apply_body, "Invoke-Apply must detect /etc/wsl.conf updates")
        self.assertIn("--terminate", apply_body, "Invoke-Apply must restart distro when /etc/wsl.conf changes")

        # Shared mirrored loopback mark bitmasking and Invoke-Destroy cleanup (#272)
        self.assertIn(
            "ct mark set ct mark |",
            hardening_sh,
            "box-hardening.sh must bitwise-OR SHARED_MARK_HEX in wsl_agent_sandbox_shared",
        )
        destroy_match = re.search(r"function Invoke-Destroy\s*\{(.*?)\n\}", box_ps1, re.DOTALL)
        self.assertIsNotNone(destroy_match, "Could not locate Invoke-Destroy in box.ps1")
        destroy_body = destroy_match.group(1)
        self.assertIn(
            "wsl_agent_sandbox_shared",
            destroy_body,
            "Invoke-Destroy must clean up wsl_agent_sandbox_shared when no other sandbox mangle tables remain",
        )
        self.assertIn(
            "0x00002604",
            destroy_body,
            "Invoke-Destroy must clean up shared 0x00002604 ip rules when no other sandbox mangle tables remain",
        )

        # Sync-HostIpsIfChanged must use --firewall-only mode in box-hardening.sh (#273)
        with open(os.path.join(REPO_ROOT, "scripts", "lib", "Wsl.ps1"), encoding="utf-8") as f:
            wsl_ps1 = f.read()
        self.assertIn("--firewall-only", hardening_sh, "box-hardening.sh must implement --firewall-only")
        sync_match = re.search(r"function Sync-HostIpsIfChanged\s*\{(.*?)\n\}", wsl_ps1, re.DOTALL)
        self.assertIsNotNone(sync_match, "Could not locate Sync-HostIpsIfChanged in scripts/lib/Wsl.ps1")
        self.assertIn(
            "--firewall-only",
            sync_match.group(1),
            "Sync-HostIpsIfChanged must invoke box-hardening.sh --firewall-only",
        )

        # Redundant systemd-resolved must be masked in provision.sh and apply-policy.sh (#274)
        with open(os.path.join(REPO_ROOT, "scripts", "linux", "apply-policy.sh"), encoding="utf-8") as f:
            apply_sh = f.read()
        for name, content in (("provision.sh", provision_sh), ("apply-policy.sh", apply_sh)):
            self.assertIn("systemd-resolved.service", content, f"{name} must mask systemd-resolved.service")
            self.assertIn("systemctl mask", content, f"{name} must call systemctl mask on systemd-resolved units")

        # Invoke-Doctor must check systemd-resolved contention and CGNAT 100.64.0.0/10 overlap (#276)
        doctor_match = re.search(r"function Invoke-Doctor\s*\{(.*?)\n\}", box_ps1, re.DOTALL)
        self.assertIsNotNone(doctor_match, "Could not locate Invoke-Doctor in box.ps1")
        doctor_body = doctor_match.group(1)
        self.assertIn("systemd-resolved.service", doctor_body, "Invoke-Doctor must check systemd-resolved.service")
        self.assertIn("100.64.0.0/10", doctor_body, "Invoke-Doctor must check 100.64.0.0/10 VPN/CGNAT overlap")
        self.assertIn("Test-DockerDesktopDistroIntegrated", doctor_body, "Invoke-Doctor must check Docker Desktop WSL Integration")
        self.assertIn("/proc/self/mountinfo", doctor_body, "Invoke-Doctor must check /proc/self/mountinfo for stacked mounts")

        # Sync-DockerDesktopSocketBridge must be idempotent and unwind stacked mounts with umount -l (#277)
        bridge_match = re.search(r"function Sync-DockerDesktopSocketBridge\s*\{(.*?)\n\}", wsl_ps1, re.DOTALL)
        self.assertIsNotNone(bridge_match, "Could not locate Sync-DockerDesktopSocketBridge in Wsl.ps1")
        bridge_body = bridge_match.group(1)
        self.assertIn("/proc/self/mountinfo", bridge_body)
        self.assertIn("stat -c", bridge_body)
        self.assertIn("umount -l", bridge_body)

    def test_box_context_explain_catalog_matches_box_schema(self):
        import importlib.util

        with open(os.path.join(REPO_ROOT, "box.schema.json"), encoding="utf-8") as f:
            schema = json.load(f)
        schema_props = schema["properties"]

        spec = importlib.util.spec_from_file_location(
            "box_sync_context",
            os.path.join(REPO_ROOT, "scripts", "linux", "box-sync-context.py"),
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        for topic, entry in mod.EXPLAIN_CATALOG.items():
            sec = entry["schemaSection"]
            self.assertIn(sec, schema_props, f"Explain topic {topic!r} references unknown schemaSection {sec!r}")
            sec_schema = schema_props[sec]
            sec_keys = set((sec_schema.get("properties") or sec_schema.get("items", {}).get("properties") or {}).keys())
            for key in entry["schemaKeys"]:
                self.assertIn(key, sec_keys, f"Explain topic {topic!r} references unknown schemaKey {sec}.{key}")
            self.assertTrue(entry.get("settings"), f"Explain topic {topic!r} must define at least one setting entry")
            for st in entry["settings"]:
                self.assertTrue(st.get("inherentRisks"), f"Explain setting {st.get('setting')} missing inherentRisks")
                self.assertTrue(st.get("lockdownSteps"), f"Explain setting {st.get('setting')} missing lockdownSteps")

    def test_box_json_and_example_agent_context_defaults(self):
        with open(os.path.join(REPO_ROOT, "box.json"), encoding="utf-8") as f:
            box_cfg = json.load(f)
        with open(os.path.join(REPO_ROOT, "box.example.json"), encoding="utf-8") as f:
            example_cfg = json.load(f)

        self.assertEqual(box_cfg.get("agentContext", {}).get("instructionSyncMode"), "none")
        self.assertIs(box_cfg.get("agentContext", {}).get("includePostureHints"), True)
        self.assertEqual(example_cfg.get("agentContext", {}).get("instructionSyncMode"), "skill-only")
        self.assertIs(example_cfg.get("agentContext", {}).get("includePostureHints"), True)

    def test_network_vpn_diagnostics_doc_exists_and_is_linked(self):
        doc_path = os.path.join(REPO_ROOT, "docs", "network-vpn-diagnostics.md")
        self.assertTrue(os.path.isfile(doc_path), "docs/network-vpn-diagnostics.md must exist")
        with open(doc_path, encoding="utf-8") as f:
            doc_text = f.read()
        self.assertGreater(len(doc_text.strip()), 200, "docs/network-vpn-diagnostics.md must be non-empty")

        with open(os.path.join(REPO_ROOT, "README.md"), encoding="utf-8") as f:
            readme_md = f.read()
        self.assertIn("docs/network-vpn-diagnostics.md", readme_md, "README.md must link to docs/network-vpn-diagnostics.md")

        with open(os.path.join(REPO_ROOT, "docs", "security-architecture.md"), encoding="utf-8") as f:
            sec_md = f.read()
        self.assertIn("network-vpn-diagnostics.md", sec_md, "docs/security-architecture.md must link to network-vpn-diagnostics.md")

    def test_no_direct_wsl_sh_c_calls_with_inner_double_quotes(self):
        """Guard against PowerShell 5.1/7 stripping inner double quotes in `& wsl.exe ... sh -c` calls."""
        ps_files = [os.path.join(REPO_ROOT, "box.ps1")] + sorted(
            glob.glob(os.path.join(REPO_ROOT, "scripts", "lib", "*.ps1"))
        )
        violations = []
        # Match direct PowerShell `& wsl.exe` or `& $wslCmd.Source` calling `-- sh -c '...'` where '...' contains '"'
        direct_single_quoted = re.compile(
            r'&\s+(?:wsl\.exe|\$wslCmd\.Source)\b[^\n]*--\s+(?:ba)?sh\s+-[a-z]*c\s+\'([^\'\n]*"[^\'\n]*)\''
        )
        for path in ps_files:
            with open(path, encoding="utf-8") as f:
                for lineno, line in enumerate(f, start=1):
                    if direct_single_quoted.search(line):
                        rel = os.path.relpath(path, REPO_ROOT)
                        violations.append(f"{rel}:{lineno}: {line.strip()}")
        self.assertEqual(
            violations,
            [],
            "Direct `& wsl.exe ... sh -c` with inner double quotes breaks under PowerShell; use Invoke-WslShCommand instead:\n"
            + "\n".join(violations),
        )


if __name__ == "__main__":
    unittest.main()
