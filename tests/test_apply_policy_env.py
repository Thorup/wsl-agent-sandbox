import json
import os
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APPLY_POLICY_SH = os.path.join(REPO_ROOT, "scripts", "linux", "apply-policy.sh")
BOX_HARDENING_SH = os.path.join(REPO_ROOT, "scripts", "linux", "box-hardening.sh")
INSTALL_TOOLS_SH = os.path.join(REPO_ROOT, "scripts", "linux", "install-tools.sh")
UPGRADE_TOOLS_SH = os.path.join(REPO_ROOT, "scripts", "linux", "upgrade-tools.sh")


@unittest.skipIf(shutil.which("bash") is None, "bash executable is required")
class TestApplyPolicyEnv(unittest.TestCase):
    def _run_render_env(self, policy: dict, host_ips_text: str, mock_gateway: str | None = None):
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "policy.json")
            host_ips_path = os.path.join(tmpdir, "host_ips.txt")
            profile_path = os.path.join(tmpdir, "99-agent-box.sh")
            env_path = os.path.join(tmpdir, "environment")
            mock_bin = os.path.join(tmpdir, "mock-bin")
            os.makedirs(mock_bin, exist_ok=True)

            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump(policy, f)
            with open(host_ips_path, "w", encoding="utf-8") as f:
                f.write(host_ips_text)

            mock_ip = os.path.join(mock_bin, "ip")
            with open(mock_ip, "w", encoding="utf-8") as f:
                if mock_gateway:
                    f.write(f"#!/usr/bin/env bash\necho 'default via {mock_gateway} dev eth0 proto kernel'\n")
                else:
                    f.write("#!/usr/bin/env bash\nexit 0\n")
            os.chmod(mock_ip, 0o755)

            env = os.environ.copy()
            env["PATH"] = f"{mock_bin}:{env.get('PATH', '')}"

            bash_cmd = (
                f'source "{APPLY_POLICY_SH}" && '
                f'render_agent_env "{policy_path}" "{host_ips_path}" "{profile_path}" "{env_path}"'
            )
            res = subprocess.run(["bash", "-c", bash_cmd], env=env, text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, f"stderr: {res.stderr}")

            with open(profile_path, encoding="utf-8") as f:
                profile_content = f.read()
            with open(env_path, encoding="utf-8") as f:
                env_content = f.read()

            leftover_tmps = [name for name in os.listdir(tmpdir) if ".tmp." in name]
            self.assertEqual(leftover_tmps, [], f"Expected no leftover temp files, found: {leftover_tmps}")
            return profile_content, env_content

    def test_open_mode_omits_proxy_and_no_proxy(self):
        policy = {"network": {"egressMode": "open", "allowedHostPorts": [{"port": 11434, "protocol": "tcp"}]}}
        profile, env_file = self._run_render_env(policy, "172.24.160.1\n", mock_gateway="172.24.160.1")
        for content in (profile, env_file):
            self.assertNotIn("HTTP_PROXY=", content)
            self.assertNotIn("NO_PROXY=", content)
            self.assertNotIn("no_proxy=", content)

    def test_allowlist_without_allowed_host_ports_sets_both_no_proxy_cases(self):
        policy = {"network": {"egressMode": "allowlist", "allowedHostPorts": []}}
        profile, env_file = self._run_render_env(policy, "172.24.160.1\n", mock_gateway="172.24.160.1")
        expected = "localhost,127.0.0.1,::1"
        self.assertIn(f'export NO_PROXY="{expected}"', profile)
        self.assertIn(f'export no_proxy="{expected}"', profile)
        self.assertIn(f'NO_PROXY="{expected}"', env_file)
        self.assertIn(f'no_proxy="{expected}"', env_file)

    def test_allowlist_with_allowed_host_ports_appends_deduped_ipv4_hosts(self):
        policy = {
            "network": {
                "egressMode": "allowlist",
                "allowedHostPorts": [{"port": 11434, "protocol": "tcp"}],
            }
        }
        host_ips = "# comment\n127.0.0.1\n::1\nfe80::1%eth0\n192.168.1.50\n172.24.160.1\n192.168.1.50\n"
        profile, env_file = self._run_render_env(policy, host_ips, mock_gateway="172.24.160.1")
        expected = "localhost,127.0.0.1,::1,192.168.1.50,172.24.160.1"
        self.assertIn(f'export NO_PROXY="{expected}"', profile)
        self.assertIn(f'export no_proxy="{expected}"', profile)
        self.assertIn(f'NO_PROXY="{expected}"', env_file)
        self.assertIn(f'no_proxy="{expected}"', env_file)

    def test_allowlist_uses_deterministic_per_uid_egress_proxy_port(self):
        for uid, expected_port in ((26040, 3128), (26050, 25200), (26100, 30900), (27005, 28112)):
            policy = {
                "agentUser": {"name": "agent", "uid": uid, "gid": uid},
                "network": {"egressMode": "allowlist", "allowedHostPorts": []},
            }
            profile, env_file = self._run_render_env(policy, "")
            self.assertIn(f'export HTTP_PROXY="http://127.0.0.1:{expected_port}"', profile)
            self.assertIn(f'export https_proxy="http://127.0.0.1:{expected_port}"', profile)
            self.assertIn(f'HTTP_PROXY="http://127.0.0.1:{expected_port}"', env_file)
            self.assertIn(f'https_proxy="http://127.0.0.1:{expected_port}"', env_file)

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_policy = os.path.join(tmpdir, "bad.json")
            with open(bad_policy, "w", encoding="utf-8") as f:
                json.dump({"agentUser": {"name": "agent", "uid": 22999, "gid": 22999}}, f)
            bad_res = subprocess.run(
                [
                    "bash",
                    "-c",
                    f'source "{APPLY_POLICY_SH}" && render_agent_env "{bad_policy}" "{tmpdir}/h.txt" "{tmpdir}/p.sh" "{tmpdir}/e"',
                ],
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(bad_res.returncode, 0)
            self.assertIn("must be between 23000 and 27948", bad_res.stderr)


@unittest.skipIf(shutil.which("bash") is None, "bash executable is required")
class TestBoxHardeningMaintenanceEgress(unittest.TestCase):
    def _render_nft(
        self,
        maintenance_open: bool,
        block_host_and_lan: bool = True,
        log_drops: bool = False,
        probe_log_support: bool = False,
        path_prefix: str | None = None,
        host_ips_text: str = "172.24.160.1\n",
        allowed_host_ports: list[dict] | None = None,
    ) -> str:
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "policy.json")
            host_ips_path = os.path.join(tmpdir, "host_ips.txt")
            resolv_path = os.path.join(tmpdir, "resolv.conf")
            nft_path = os.path.join(tmpdir, "nftables.conf")

            policy = {
                "distroName": "Ubuntu-Test",
                "agentUser": {"name": "nonexistent-dry-run-user", "uid": 26040, "gid": 26040},
                "network": {
                    "egressMode": "allowlist",
                    "blockHostAndLan": block_host_and_lan,
                    "logDrops": log_drops,
                    "blockedCidrs": ["10.0.0.0/8", "192.168.0.0/16"],
                    "allowedHostPorts": allowed_host_ports or [],
                },
            }
            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump(policy, f)
            with open(host_ips_path, "w", encoding="utf-8") as f:
                f.write(host_ips_text)
            with open(resolv_path, "w", encoding="utf-8") as f:
                f.write("nameserver 10.255.255.254\n")

            env = os.environ.copy()
            env["BOX_RESOLV_CONF"] = resolv_path
            if maintenance_open:
                env["BOX_MAINTENANCE_EGRESS_OPEN"] = "1"
            else:
                env.pop("BOX_MAINTENANCE_EGRESS_OPEN", None)
            if probe_log_support:
                env["BOX_PROBE_LOG_SUPPORT"] = "1"
            else:
                env.pop("BOX_PROBE_LOG_SUPPORT", None)
            if path_prefix:
                env["PATH"] = f"{path_prefix}:{env.get('PATH', '')}"

            res = subprocess.run(
                ["bash", BOX_HARDENING_SH, "--dry-run-nft", policy_path, host_ips_path, nft_path],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stderr: {res.stderr}")
            with open(nft_path, encoding="utf-8") as f:
                return f.read()

    def test_strict_allowlist_drops_dns_and_all_direct_egress(self):
        nft = self._render_nft(maintenance_open=False)
        self.assertNotIn("udp dport 53 accept", nft)
        self.assertNotIn("tcp dport 53 accept", nft)
        self.assertIn('oifname "lo" udp dport 53 drop', nft)
        self.assertIn('oifname "lo" tcp dport 53 drop', nft)
        self.assertLess(nft.index('oifname "lo" udp dport 53 drop'), nft.index('oifname "lo" accept'))
        self.assertLess(nft.index('oifname "lo" tcp dport 53 drop'), nft.index('oifname "lo" accept'))
        self.assertIn('oifname "loopback0" drop', nft)
        self.assertIn("172.24.160.1", nft)
        self.assertIn("\n        drop\n", nft)

    def test_maintenance_egress_open_keeps_block_host_and_lan_and_allows_dns(self):
        nft = self._render_nft(maintenance_open=True)
        self.assertIn("ip daddr { 10.255.255.254 } udp dport 53 accept", nft)
        self.assertIn("ip daddr { 10.255.255.254 } tcp dport 53 accept", nft)
        self.assertNotIn('oifname "lo" udp dport 53', nft)
        self.assertNotIn('oifname "lo" tcp dport 53', nft)
        self.assertIn('oifname "loopback0" drop', nft)
        self.assertIn("172.24.160.1", nft)
        self.assertIn("10.0.0.0/8", nft)
        self.assertNotIn("\n        drop\n", nft)

    def test_allowed_host_ports_emits_ipv4_and_ipv6_accept_rules_before_drops(self):
        import re

        nft = self._render_nft(
            maintenance_open=False,
            block_host_and_lan=True,
            host_ips_text="192.168.1.50\nfd00::50\n",
            allowed_host_ports=[
                {"port": 8080, "protocol": "tcp"},
                {"port": 5353, "protocol": "udp"},
            ],
        )
        tcp_v4 = re.search(r"^\s*ip daddr \{[^}]*\b192\.168\.1\.50\b[^}]*\} tcp dport \{ 8080 \} accept$", nft, re.M)
        tcp_v6 = re.search(r"^\s*ip6 daddr \{[^}]*\bfd00::50\b[^}]*\} tcp dport \{ 8080 \} accept$", nft, re.M)
        udp_v4 = re.search(r"^\s*ip daddr \{[^}]*\b192\.168\.1\.50\b[^}]*\} udp dport \{ 5353 \} accept$", nft, re.M)
        udp_v6 = re.search(r"^\s*ip6 daddr \{[^}]*\bfd00::50\b[^}]*\} udp dport \{ 5353 \} accept$", nft, re.M)
        drop_v4 = re.search(r"^\s*ip daddr \{[^}]*\b192\.168\.1\.50\b[^}]*\} drop$", nft, re.M)
        drop_v6 = re.search(r"^\s*ip6 daddr \{[^}]*\bfd00::50\b[^}]*\} drop$", nft, re.M)

        for name, m in (
            ("tcp_v4", tcp_v4),
            ("tcp_v6", tcp_v6),
            ("udp_v4", udp_v4),
            ("udp_v6", udp_v6),
            ("drop_v4", drop_v4),
            ("drop_v6", drop_v6),
        ):
            self.assertIsNotNone(m, f"Missing {name} rule in:\n{nft}")

        self.assertLess(tcp_v4.start(), drop_v4.start())
        self.assertLess(udp_v4.start(), drop_v4.start())
        self.assertLess(tcp_v6.start(), drop_v6.start())
        self.assertLess(udp_v6.start(), drop_v6.start())

    def test_allowlist_only_with_log_drops_emits_log_and_drop_chain(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = os.path.join(tmpdir, "mock-bin")
            os.makedirs(mock_bin, exist_ok=True)
            nft_stub = os.path.join(mock_bin, "nft")
            with open(nft_stub, "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/usr/bin/env bash\nexit 0\n")
            os.chmod(nft_stub, 0o755)

            nft_text = self._render_nft(
                maintenance_open=False,
                block_host_and_lan=False,
                log_drops=True,
                probe_log_support=True,
                path_prefix=mock_bin,
            )
            self.assertIn("    chain log_and_drop {", nft_text)
            self.assertIn('        oifname "lo" udp dport 53 jump log_and_drop', nft_text)
            self.assertIn('        oifname "lo" tcp dport 53 jump log_and_drop', nft_text)
            self.assertLess(
                nft_text.index('oifname "lo" tcp dport 53 jump log_and_drop'),
                nft_text.index('oifname "lo" accept'),
            )
            self.assertIn("        jump log_and_drop", nft_text)
            self.assertLess(nft_text.index("chain log_and_drop {"), nft_text.index("chain output {"))

            real_nft = shutil.which("nft") or ("/usr/sbin/nft" if os.path.isfile("/usr/sbin/nft") else None)
            if real_nft:
                nft_conf = os.path.join(tmpdir, "rendered.conf")
                with open(nft_conf, "w", encoding="utf-8", newline="\n") as f:
                    f.write(nft_text)
                chk = subprocess.run([real_nft, "-c", "-f", nft_conf], text=True, capture_output=True)
                if chk.returncode != 0 and "Operation not permitted" not in chk.stderr:
                    self.fail(f"nft -c -f failed on allowlist-only ruleset:\n{chk.stderr}\n{nft_text}")

            maint_text = self._render_nft(
                maintenance_open=True,
                block_host_and_lan=False,
                log_drops=True,
                probe_log_support=True,
                path_prefix=mock_bin,
            )
            self.assertNotIn("chain log_and_drop {", maint_text)
            self.assertNotIn("jump log_and_drop", maint_text)

    def test_install_nftables_rules_validates_before_deleting_existing_table(self):
        import ast
        import re

        with open(BOX_HARDENING_SH, encoding="utf-8") as f:
            script_text = f.read()
        match = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF\b", script_text, re.DOTALL)
        self.assertIsNotNone(match)
        header_part = match.group(1).split("# --- A.", 1)[0]
        tree = ast.parse(header_part, filename=BOX_HARDENING_SH)
        kept = [
            node
            for node in tree.body
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef))
            or (
                isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id.isupper() for t in node.targets)
            )
        ]
        mod_ast = ast.Module(body=kept, type_ignores=[])
        ast.fix_missing_locations(mod_ast)

        for check_rc in (1, 0):
            with tempfile.TemporaryDirectory() as tmpdir:
                mock_bin = os.path.join(tmpdir, "mock-bin")
                nft_log = os.path.join(tmpdir, "nft-calls.log")
                conf_file = os.path.join(tmpdir, "nftables.conf")
                os.makedirs(mock_bin, exist_ok=True)
                nft_stub = os.path.join(mock_bin, "nft")
                with open(nft_stub, "w", encoding="utf-8", newline="\n") as f:
                    f.write(
                        "#!/usr/bin/env bash\n"
                        f'echo "$*" >> "{nft_log}"\n'
                        f'if [[ "${{1:-}}" == "-c" ]]; then echo "mock check rc={check_rc}" >&2; exit {check_rc}; fi\n'
                        "exit 0\n"
                    )
                os.chmod(nft_stub, 0o755)

                ns = {"agent_uid": 26040}
                exec(compile(mod_ast, BOX_HARDENING_SH, "exec"), ns)
                orig_path = os.environ.get("PATH", "")
                os.environ["PATH"] = f"{mock_bin}:{orig_path}"
                try:
                    if check_rc != 0:
                        import contextlib
                        import io

                        err_buf = io.StringIO()
                        with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as ctx:
                            ns["install_nftables_rules"](conf_file, "table inet wsl_agent_sandbox_26040 {}\n")
                        self.assertEqual(ctx.exception.code, 1)
                        self.assertIn("ERROR validating nftables config", err_buf.getvalue())
                        with open(nft_log, encoding="utf-8") as lf:
                            calls = lf.read().splitlines()
                        self.assertEqual(len(calls), 1, calls)
                        self.assertTrue(calls[0].startswith("-c -f "), calls)
                    else:
                        ns["install_nftables_rules"](conf_file, "table inet wsl_agent_sandbox_26040 {}\n")
                        with open(conf_file, encoding="utf-8") as lf_conf:
                            written_conf = lf_conf.read()
                        self.assertIn("table inet wsl_agent_sandbox_26040 {}\nflush table inet wsl_agent_sandbox_26040\n", written_conf)
                        with open(nft_log, encoding="utf-8") as lf:
                            calls = lf.read().splitlines()
                        self.assertGreaterEqual(len(calls), 2, calls)
                        self.assertTrue(calls[0].startswith("-c -f "), calls)
                        self.assertFalse(any(c.startswith("delete table inet wsl_agent_sandbox_26040") for c in calls), calls)
                        self.assertTrue(calls[-1].startswith("-f "), calls)
                finally:
                    os.environ["PATH"] = orig_path

    def test_mangle_output_scopes_skuid_first_and_uses_bitmasked_marks(self):
        import ast
        import re

        with open(BOX_HARDENING_SH, encoding="utf-8") as f:
            hardening_sh = f.read()
        match = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF\b", hardening_sh, re.DOTALL)
        self.assertIsNotNone(match)
        header_part = match.group(1).split("# --- A.", 1)[0]
        tree = ast.parse(header_part, filename=BOX_HARDENING_SH)
        kept = [
            node
            for node in tree.body
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef))
            or (
                isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id.isupper() for t in node.targets)
            )
        ]
        mod_ast = ast.Module(body=kept, type_ignores=[])
        ast.fix_missing_locations(mod_ast)
        with tempfile.TemporaryDirectory() as tmpdir:
            resolv_path = os.path.join(tmpdir, "resolv.conf")
            host_ips_path = os.path.join(tmpdir, "host_ips.txt")
            with open(resolv_path, "w", encoding="utf-8") as f:
                f.write("nameserver 10.255.255.254\n")
            with open(host_ips_path, "w", encoding="utf-8") as f:
                f.write("192.168.1.50\n")
            ns = {
                "agent_uid": 26040,
                "resolv_conf_path": resolv_path,
                "host_ips_file": host_ips_path,
                "maintenance_egress_open": False,
                "policy": {
                    "network": {
                        "blockHostAndLan": True,
                        "allowedHostPorts": [{"port": 8080, "protocol": "tcp"}],
                    }
                },
            }
            exec(compile(mod_ast, BOX_HARDENING_SH, "exec"), ns)
            nft_text, _, _ = ns["render_nftables_rules"](has_loopback0=True, probe_log_support=False)
            mangle_match = re.search(r"chain mangle_output \{(.*?)\n    \}", nft_text, re.DOTALL)
            self.assertIsNotNone(mangle_match, nft_text)
            mangle_body = mangle_match.group(1)
            skuid_pos = mangle_body.find("meta skuid != 26040 accept")
            ct_pos = mangle_body.find("ct mark & 0x00002604 == 0x00002604 meta mark set meta mark | 0x00002604 accept")
            self.assertGreater(skuid_pos, -1, mangle_body)
            self.assertGreater(ct_pos, skuid_pos, mangle_body)
            self.assertIn("tcp dport { 8080 } meta mark set meta mark | 0x00002604 accept", mangle_body)

    def test_box_hardening_firewall_only_rejects_extra_args_and_gates_mounts(self):
        proc = subprocess.run(
            ["bash", BOX_HARDENING_SH, "--firewall-only", "unexpected"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--firewall-only takes no additional arguments", proc.stderr)

        with open(BOX_HARDENING_SH, encoding="utf-8") as f:
            hardening_sh = f.read()
        self.assertIn('if [[ "${DRY_RUN_NFT}" -eq 0 && "${FIREWALL_ONLY}" -eq 0 ]]; then', hardening_sh)
        self.assertIn("if firewall_only:", hardening_sh)
        self.assertIn("firewallOnly={firewall_only}", hardening_sh)

    def test_scripts_ordering_and_proxy_unset_contracts(self):
        with open(APPLY_POLICY_SH, encoding="utf-8") as f:
            apply_sh = f.read()
        with open(INSTALL_TOOLS_SH, encoding="utf-8") as f:
            install_sh = f.read()
        with open(UPGRADE_TOOLS_SH, encoding="utf-8") as f:
            upgrade_sh = f.read()

        open_pos = apply_sh.find("BOX_MAINTENANCE_EGRESS_OPEN=1 /usr/local/sbin/box-hardening.sh")
        install_pos = apply_sh.find("/usr/local/sbin/box-install-tools.sh")
        restore_pos = apply_sh.rfind("/usr/local/sbin/box-hardening.sh")
        self.assertGreater(open_pos, -1)
        self.assertGreater(install_pos, open_pos)
        self.assertGreater(restore_pos, install_pos)

        expected_unset = "unset BASH_ENV HTTP_PROXY HTTPS_PROXY http_proxy https_proxy"
        self.assertIn(expected_unset, install_sh)
        self.assertIn(expected_unset, upgrade_sh)
        self.assertIn("BOX_MAINTENANCE_EGRESS_OPEN=1 /usr/local/sbin/box-hardening.sh", upgrade_sh)

    def test_unset_bash_env_prevents_nested_bash_from_reexporting_proxy(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            profile_script = os.path.join(tmpdir, "99-agent-box.sh")
            mock_bin = os.path.join(tmpdir, "mock-bin")
            os.makedirs(mock_bin, exist_ok=True)
            with open(profile_script, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    f'export BASH_ENV="{profile_script}"\n'
                    'export HTTP_PROXY="http://127.0.0.1:3128"\n'
                    'export HTTPS_PROXY="http://127.0.0.1:3128"\n'
                    'export http_proxy="http://127.0.0.1:3128"\n'
                    'export https_proxy="http://127.0.0.1:3128"\n'
                )

            # Negative control: unsetting proxy vars without BASH_ENV lets nested bash re-export them.
            env = os.environ.copy()
            env["BASH_ENV"] = profile_script
            env["HTTP_PROXY"] = "http://127.0.0.1:3128"
            env["HTTPS_PROXY"] = "http://127.0.0.1:3128"
            probe_cmd = 'bash -c \'printf "%s|%s|%s" "${HTTP_PROXY:-}" "${HTTPS_PROXY:-}" "${BASH_ENV:-}"\''
            neg = subprocess.run(
                ["bash", "-c", f"unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; {probe_cmd}"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(neg.returncode, 0, neg.stderr)
            self.assertEqual(neg.stdout, f"http://127.0.0.1:3128|http://127.0.0.1:3128|{profile_script}")

            # Mock su to simulate login shell sourcing 99-agent-box.sh before running -c command.
            mock_su = os.path.join(mock_bin, "su")
            with open(mock_su, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    'cmd="${*: -1}"\n'
                    f'source "{profile_script}"\n'
                    'bash -c "${cmd}"\n'
                )
            os.chmod(mock_su, 0o755)
            env_with_mock = env.copy()
            env_with_mock["PATH"] = f"{mock_bin}:{env.get('PATH', '')}"

            for script_path in (INSTALL_TOOLS_SH, UPGRADE_TOOLS_SH):
                with open(script_path, encoding="utf-8") as f:
                    lines = f.read().splitlines()

                top_unset = next(
                    (line.strip() for line in lines if line.strip().startswith("unset ") and "HTTP_PROXY" in line),
                    "",
                )
                self.assertIn("BASH_ENV", top_unset, f"Top-level unset missing BASH_ENV in {script_path}")

                # Verify top-level unset keeps nested non-interactive bash subshells proxy-free.
                top_res = subprocess.run(
                    ["bash", "-c", f"{top_unset}; {probe_cmd}"],
                    env=env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(top_res.returncode, 0, top_res.stderr)
                self.assertEqual(top_res.stdout, "||", f"Unexpected env leak via top-level unset in {script_path}")

                # Extract run_as_agent_no_proxy() and verify nested bash subshells stay proxy-free.
                fn_lines = []
                in_fn = False
                for line in lines:
                    if line.startswith("run_as_agent_no_proxy()"):
                        in_fn = True
                    if in_fn:
                        fn_lines.append(line)
                        if line.strip() == "}":
                            break
                fn_body = "\n".join(fn_lines)
                self.assertIn("run_as_agent_no_proxy()", fn_body, f"Missing helper in {script_path}")

                helper_res = subprocess.run(
                    [
                        "bash",
                        "-c",
                        f'AGENT_NAME=agent\n{fn_body}\nrun_as_agent_no_proxy "$1"',
                        "_",
                        probe_cmd,
                    ],
                    env=env_with_mock,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(helper_res.returncode, 0, helper_res.stderr)
                self.assertEqual(
                    helper_res.stdout,
                    "||",
                    f"Unexpected env leak via run_as_agent_no_proxy in {script_path}",
                )


@unittest.skipIf(shutil.which("bash") is None, "bash executable is required")
class TestApplyPolicyExitTrap(unittest.TestCase):
    def _run_main_with_stubs(
        self,
        fail_install_tools: bool = False,
        fail_initial_hardening: bool = False,
        policy: dict | None = None,
        dpkg_fail_on_empty: bool = False,
        host_ips_text: str = "",
    ):
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "policy.json")
            host_ips_path = os.path.join(tmpdir, "host_ips.txt")
            profile_path = os.path.join(tmpdir, "99-agent-box.sh")
            env_path = os.path.join(tmpdir, "environment")
            hardening_stub = os.path.join(tmpdir, "box-hardening.sh")
            install_tools_stub = os.path.join(tmpdir, "box-install-tools.sh")
            hardening_log = os.path.join(tmpdir, "hardening.log")
            script_copy = os.path.join(tmpdir, "apply-policy.sh")
            mock_bin = os.path.join(tmpdir, "mock-bin")
            os.makedirs(mock_bin, exist_ok=True)

            if policy is None:
                policy = {"packages": {"apt": []}, "docker": {"enabled": False}, "network": {"egressMode": "open"}}
            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump(policy, f)
            with open(host_ips_path, "w", encoding="utf-8") as f:
                f.write(host_ips_text)

            install_marker = os.path.join(tmpdir, "install-tools-ran.txt")
            with open(hardening_stub, "w", encoding="utf-8") as f:
                if fail_initial_hardening:
                    f.write(
                        "#!/usr/bin/env bash\n"
                        f'echo "open=${{BOX_MAINTENANCE_EGRESS_OPEN:-0}}" >> "{hardening_log}"\n'
                        'if [[ "${BOX_MAINTENANCE_EGRESS_OPEN:-0}" == "1" ]]; then exit 1; fi\n'
                    )
                else:
                    f.write(f'#!/usr/bin/env bash\necho "open=${{BOX_MAINTENANCE_EGRESS_OPEN:-0}}" >> "{hardening_log}"\n')
            os.chmod(hardening_stub, 0o755)

            with open(install_tools_stub, "w", encoding="utf-8") as f:
                if fail_install_tools:
                    f.write(f'#!/usr/bin/env bash\ntouch "{install_marker}"\nexit 42\n')
                else:
                    f.write(f'#!/usr/bin/env bash\ntouch "{install_marker}"\nexit 0\n')
            os.chmod(install_tools_stub, 0o755)
            self._last_install_tools_ran = False

            dpkg_body = 'if [[ -z "${2:-}" ]]; then exit 2; fi\nexit 0' if dpkg_fail_on_empty else "exit 0"
            for tool, body in (("id", "echo 0"), ("pidof", "exit 1"), ("ip", "exit 0"), ("dpkg", dpkg_body)):
                tool_path = os.path.join(mock_bin, tool)
                with open(tool_path, "w", encoding="utf-8") as f:
                    f.write(f"#!/usr/bin/env bash\n{body}\n")
                os.chmod(tool_path, 0o755)

            with open(APPLY_POLICY_SH, encoding="utf-8") as f:
                content = f.read()
            content = (
                content.replace("/etc/wsl-agent-sandbox/policy.json", policy_path)
                .replace("/etc/wsl-agent-sandbox/host_ips.txt", host_ips_path)
                .replace("/etc/profile.d/99-agent-box.sh", profile_path)
                .replace("/etc/environment", env_path)
                .replace("/usr/local/sbin/box-hardening.sh", hardening_stub)
                .replace("/usr/local/sbin/box-install-tools.sh", install_tools_stub)
                .replace("/usr/local/sbin/box-sync-context.py", os.path.join(tmpdir, "missing-sync.py"))
            )
            with open(script_copy, "w", encoding="utf-8") as f:
                f.write(content)
            os.chmod(script_copy, 0o755)

            env = os.environ.copy()
            env["PATH"] = f"{mock_bin}:{env.get('PATH', '')}"
            env["BOX_WSL_CONF"] = os.path.join(tmpdir, "wsl.conf")
            res = subprocess.run(["bash", script_copy], env=env, text=True, capture_output=True)
            with open(hardening_log, encoding="utf-8") as f:
                calls = f.read().splitlines()
            self._last_profile_text = ""
            self._last_env_text = ""
            self._last_install_tools_ran = os.path.exists(install_marker)
            if os.path.isfile(profile_path):
                with open(profile_path, encoding="utf-8") as f:
                    self._last_profile_text = f.read()
            if os.path.isfile(env_path):
                with open(env_path, encoding="utf-8") as f:
                    self._last_env_text = f.read()
            return res, calls

    def test_main_exits_zero_without_unbound_variable_in_exit_trap(self):
        res, calls = self._run_main_with_stubs(fail_install_tools=False)
        self.assertEqual(res.returncode, 0, f"stderr: {res.stderr}")
        self.assertNotIn("unbound variable", res.stderr)
        self.assertEqual(calls, ["open=1", "open=0"])

    def test_main_restores_strict_egress_via_exit_trap_on_mid_run_failure(self):
        res, calls = self._run_main_with_stubs(fail_install_tools=True)
        self.assertEqual(res.returncode, 42, f"stderr: {res.stderr}")
        self.assertNotIn("unbound variable", res.stderr)
        self.assertEqual(calls, ["open=1", "open=0"])

    def test_main_handles_missing_and_null_docker_packages_network_keys(self):
        for policy in (
            {},
            {"agentUser": {"name": "agent", "uid": 26040, "gid": 26040}},
            {"packages": None, "docker": None, "network": None},
        ):
            res, calls = self._run_main_with_stubs(policy=policy, dpkg_fail_on_empty=True)
            self.assertEqual(res.returncode, 0, f"policy={policy!r} stderr: {res.stderr}")
            self.assertNotIn("KeyError", res.stderr)
            self.assertNotIn("AttributeError", res.stderr)
            self.assertEqual(calls, ["open=1", "open=0"])

    def test_main_reads_substituted_host_ips_txt_into_no_proxy(self):
        policy = {
            "packages": {"apt": []},
            "docker": {"enabled": False},
            "network": {
                "egressMode": "allowlist",
                "allowedHostPorts": [{"port": 11434, "protocol": "tcp"}],
            },
        }
        res, calls = self._run_main_with_stubs(policy=policy, host_ips_text="192.0.2.55\n")
        self.assertEqual(res.returncode, 0, f"stderr: {res.stderr}")
        self.assertEqual(calls, ["open=1", "open=0"])
        self.assertIn("192.0.2.55", self._last_profile_text)
        self.assertIn("192.0.2.55", self._last_env_text)

    def test_sync_wsl_conf_enables_generate_resolv_conf_false_idempotently(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            wsl_conf = os.path.join(tmpdir, "wsl.conf")
            # 1. Existing box wsl.conf lacking [network] inserts generateResolvConf = false before [user]
            with open(wsl_conf, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "[automount]\nenabled = false\n\n"
                    "[interop]\nenabled = false\n\n"
                    "[boot]\nsystemd = true\n\n"
                    "[user]\ndefault = agent\n"
                )
            cmd = f'source "{APPLY_POLICY_SH}" && sync_wsl_conf "{wsl_conf}"'
            r1 = subprocess.run(["bash", "-c", cmd], text=True, capture_output=True)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("generateResolvConf = false", r1.stdout)
            with open(wsl_conf, encoding="utf-8") as f:
                txt1 = f.read()
            self.assertIn("[network]\ngenerateResolvConf = false\n", txt1)
            self.assertLess(txt1.index("[network]"), txt1.index("[user]"))

            # 2. Second run is a no-op (does not rewrite / print update)
            r2 = subprocess.run(["bash", "-c", cmd], text=True, capture_output=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(r2.stdout.strip(), "")

            # 3. Existing [network] with generateResolvConf = true is corrected to false
            with open(wsl_conf, "w", encoding="utf-8", newline="\n") as f:
                f.write("[network]\ngenerateResolvConf = true\nhostname = mybox\n")
            r3 = subprocess.run(["bash", "-c", cmd], text=True, capture_output=True)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            with open(wsl_conf, encoding="utf-8") as f:
                txt3 = f.read()
            self.assertIn("[network]\ngenerateResolvConf = false\nhostname = mybox\n", txt3)

    def test_main_aborts_before_install_tools_when_hardening_fails(self):
        res, calls = self._run_main_with_stubs(fail_initial_hardening=True)
        self.assertEqual(res.returncode, 1, f"stderr: {res.stderr}")
        self.assertFalse(self._last_install_tools_ran, "box-install-tools.sh must not run after hardening fails")
        self.assertEqual(calls, ["open=1", "open=0"])


@unittest.skipIf(shutil.which("bash") is None, "bash executable is required")
class TestEgressProxyPortSecurity(unittest.TestCase):
    _PROC_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

    @staticmethod
    def _proc_row(ip_hex: str, port: int, state_hex: str, uid: int, inode: int, slot: int = 0) -> str:
        return (
            f"  {slot:2d}: {ip_hex}:{port:04X} 00000000:0000 {state_hex} "
            f"00000000:00000000 00:00000000 00000000 {uid:5d} 0 {inode} 1 0000000000000000 100 0 0 10 0\n"
        )

    @staticmethod
    def _loopback_v4_hex() -> str:
        import sys
        return f"{int.from_bytes(b'\x7f\x00\x00\x01', sys.byteorder):08X}"

    def _run_port_helper(
        self,
        action: str,
        port: int,
        tcp_rows: list[str],
        tcp6_rows: list[str] | None = None,
        systemctl_active: bool = True,
        proc_root: str | None = None,
    ):
        with tempfile.TemporaryDirectory() as tmpdir:
            tcp_path = os.path.join(tmpdir, "tcp")
            tcp6_path = os.path.join(tmpdir, "tcp6")
            mock_bin = os.path.join(tmpdir, "mock-bin")
            os.makedirs(mock_bin, exist_ok=True)
            if proc_root is None:
                proc_root = os.path.join(tmpdir, "proc")
                os.makedirs(proc_root, exist_ok=True)

            with open(tcp_path, "w", encoding="utf-8") as f:
                f.write(self._PROC_HEADER + "".join(tcp_rows))
            with open(tcp6_path, "w", encoding="utf-8") as f:
                f.write(self._PROC_HEADER + "".join(tcp6_rows or []))

            mock_ctl = os.path.join(mock_bin, "systemctl")
            with open(mock_ctl, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    f'if [[ "${{1:-}}" == "is-active" ]]; then exit {0 if systemctl_active else 3}; fi\n'
                    "exit 0\n"
                )
            os.chmod(mock_ctl, 0o755)

            env = os.environ.copy()
            env["PATH"] = f"{mock_bin}:{env.get('PATH', '')}"
            env["BOX_PROC_NET_TCP"] = tcp_path
            env["BOX_PROC_NET_TCP6"] = tcp6_path
            env["BOX_PROC_ROOT"] = proc_root
            env["BOX_PROXY_VERIFY_TIMEOUT"] = "0.1"

            cmd = f'source "{APPLY_POLICY_SH}" && ensure_egress_proxy_port "{action}" "{port}" "egress-proxy.service"'
            return subprocess.run(["bash", "-c", cmd], env=env, text=True, capture_output=True)

    def test_clear_squatters_ignores_root_and_rejects_persistent_nonroot(self):
        lo_hex = self._loopback_v4_hex()

        # Root (uid=0) listener on target port is allowed cleanly
        res_root = self._run_port_helper("clear-squatters", 3128, [self._proc_row(lo_hex, 3128, "0A", 0, 1001)])
        self.assertEqual(res_root.returncode, 0, res_root.stderr)

        # Established (01) non-root socket on target port or listener on another port is ignored
        res_other = self._run_port_helper(
            "clear-squatters",
            3128,
            [
                self._proc_row(lo_hex, 3128, "01", 26040, 1002, slot=0),
                self._proc_row(lo_hex, 3129, "0A", 26040, 1003, slot=1),
            ],
        )
        self.assertEqual(res_other.returncode, 0, res_other.stderr)

        # Persistent non-root listeners on 127.0.0.1, 0.0.0.0, or IPv6 :: must fail loudly
        for family, rows_v4, rows_v6 in (
            ("ipv4-loopback", [self._proc_row(lo_hex, 3128, "0A", 26040, 2001)], []),
            ("ipv4-wildcard", [self._proc_row("00000000", 3128, "0A", 26040, 2002)], []),
            ("ipv6-wildcard", [], [self._proc_row("0" * 32, 3128, "0A", 26040, 2003)]),
        ):
            res_bad = self._run_port_helper("clear-squatters", 3128, rows_v4, tcp6_rows=rows_v6)
            self.assertNotEqual(res_bad.returncode, 0, f"Expected failure for {family}")
            self.assertIn("SECURITY ERROR: non-root process (uid=26040) is squatting on 127.0.0.1:3128", res_bad.stderr)

    @unittest.skipIf(os.name == "nt", "POSIX /proc symlink kill semantics required")
    def test_clear_squatters_kills_process_owning_listening_socket_inode(self):
        import signal
        import sys

        with tempfile.TemporaryDirectory() as fake_proc:
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                fd_dir = os.path.join(fake_proc, str(child.pid), "fd")
                os.makedirs(fd_dir, exist_ok=True)
                os.symlink("socket:[999001]", os.path.join(fd_dir, "3"))

                res = self._run_port_helper(
                    "clear-squatters",
                    30900,
                    [self._proc_row(self._loopback_v4_hex(), 30900, "0A", 26100, 999001)],
                    proc_root=fake_proc,
                )
                rc = child.wait(timeout=2)
                self.assertEqual(rc, -signal.SIGKILL, f"Expected SIGKILL on squatter PID {child.pid}, got {rc}")
                self.assertNotEqual(res.returncode, 0)
                self.assertNotIn("another WSL2 distro", res.stderr)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    def test_clear_squatters_prints_cross_distro_hint_when_inode_absent_from_proc(self):
        lo_hex = self._loopback_v4_hex()
        with tempfile.TemporaryDirectory() as empty_proc:
            res = self._run_port_helper(
                "clear-squatters",
                3128,
                [self._proc_row(lo_hex, 3128, "0A", 1000, 777001)],
                proc_root=empty_proc,
            )
        self.assertEqual(res.returncode, 1)
        self.assertIn("SECURITY ERROR: non-root process (uid=1000) is squatting on 127.0.0.1:3128", res.stderr)
        self.assertIn("another WSL2 distro", res.stderr)
        self.assertIn("agentUser.uid", res.stderr)

    def test_verify_root_bind_checks_loopback_uid_zero_and_active_service(self):
        lo_hex = self._loopback_v4_hex()

        # Passes when systemctl is active and 127.0.0.1:<port> is bound by uid=0
        res_ok = self._run_port_helper(
            "verify-root-bind",
            30900,
            [self._proc_row(lo_hex, 30900, "0A", 0, 3001)],
            systemctl_active=True,
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

        # Fails if bound by non-root uid, wrong address (0.0.0.0), missing listener, or inactive service
        for label, rows, active in (
            ("non-root-uid", [self._proc_row(lo_hex, 30900, "0A", 26100, 3002)], True),
            ("wildcard-not-loopback", [self._proc_row("00000000", 30900, "0A", 0, 3003)], True),
            ("no-listener", [], True),
            ("service-inactive", [self._proc_row(lo_hex, 30900, "0A", 0, 3004)], False),
        ):
            res_fail = self._run_port_helper("verify-root-bind", 30900, rows, systemctl_active=active)
            self.assertEqual(res_fail.returncode, 1, f"Expected failure for {label}")
            self.assertIn("failed to bind 127.0.0.1:30900 as root", res_fail.stderr)


if __name__ == "__main__":
    unittest.main()
