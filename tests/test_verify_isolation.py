import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERIFY_SCRIPT = os.path.join(REPO_ROOT, "scripts", "linux", "verify-isolation.sh")


def _extract_bash_function(script_text: str, name: str) -> str:
    pattern = re.compile(rf"^{re.escape(name)}\(\)\s*\{{.*?^\}}", re.MULTILINE | re.DOTALL)
    match = pattern.search(script_text)
    if not match:
        raise AssertionError(f"Could not find bash function {name}() in {VERIFY_SCRIPT}")
    return match.group(0)


@unittest.skipIf(shutil.which("bash") is None, "bash executable is required")
class TestVerifyIsolationWSLInterop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(VERIFY_SCRIPT, encoding="utf-8") as f:
            script_text = f.read()
        cls.fn_interop = _extract_bash_function(script_text, "interop_disabled_in_wslconf")
        cls.fn_check = _extract_bash_function(script_text, "check_wslinterop_binfmt")

    def _run_check(self, binfmt_exists: bool, wslconf_content):
        with tempfile.TemporaryDirectory() as tmpdir:
            binfmt_path = os.path.join(tmpdir, "WSLInterop")
            if binfmt_exists:
                with open(binfmt_path, "w", encoding="utf-8") as f:
                    f.write("enabled\ninterpreter /init\n")

            conf_path = os.path.join(tmpdir, "wsl.conf")
            if wslconf_content is not None:
                with open(conf_path, "wb") as f:
                    f.write(wslconf_content.encode("utf-8"))

            # On Windows, convert paths for WSL bash if bash is WSL bash, or use POSIX paths directly on Linux.
            bash_code = "\n".join([
                "set -u",
                "PASS=0; FAIL=0; WARN=0",
                'pass() { echo "  [PASS] $*"; PASS=$((PASS + 1)); }',
                'fail() { echo "  [FAIL] $*"; FAIL=$((FAIL + 1)); }',
                'warn() { echo "  [WARN] $*"; WARN=$((WARN + 1)); }',
                self.fn_interop,
                self.fn_check,
                'binfmt_path="$1"',
                'conf_path="$2"',
                'if command -v wslpath >/dev/null 2>&1; then',
                '  if [[ "${binfmt_path}" == [A-Za-z]:* || "${binfmt_path}" == *\\\\* ]]; then',
                '    binfmt_path="$(wslpath -u "${binfmt_path}")"',
                '  fi',
                '  if [[ "${conf_path}" == [A-Za-z]:* || "${conf_path}" == *\\\\* ]]; then',
                '    conf_path="$(wslpath -u "${conf_path}")"',
                '  fi',
                'fi',
                'check_wslinterop_binfmt "${binfmt_path}" "${conf_path}"',
                'echo "COUNTS:${PASS}:${FAIL}:${WARN}"',
            ])
            proc = subprocess.run(
                ["bash", "-c", bash_code, "_", binfmt_path, conf_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"bash failed: {proc.stderr}\n{proc.stdout}")
            lines = proc.stdout.strip().splitlines()
            counts_line = [l for l in lines if l.startswith("COUNTS:")][-1]
            _, p, f_cnt, w = counts_line.split(":")
            return proc.stdout, int(p), int(f_cnt), int(w)

    def test_handler_absent_passes(self):
        out, p, f_cnt, w = self._run_check(False, None)
        self.assertEqual((p, f_cnt, w), (1, 0, 0))
        self.assertIn("[PASS]", out)

    def test_handler_present_and_interop_disabled_warns_without_failing(self):
        wslconf = "[automount]\nenabled = false\n\n[interop]\nenabled = false\nappendWindowsPath = false\n\n[boot]\nsystemd = true\n"
        out, p, f_cnt, w = self._run_check(True, wslconf)
        self.assertEqual((p, f_cnt, w), (0, 0, 1))
        self.assertIn("[WARN]", out)
        self.assertIn("VM-wide", out)
        self.assertIn("another distro", out)

    def test_handler_present_and_interop_enabled_fails(self):
        wslconf = "[interop]\nenabled = true\n"
        out, p, f_cnt, w = self._run_check(True, wslconf)
        self.assertEqual((p, f_cnt, w), (0, 1, 0))
        self.assertIn("[FAIL]", out)

    def test_handler_present_and_wslconf_missing_fails(self):
        out, p, f_cnt, w = self._run_check(True, None)
        self.assertEqual((p, f_cnt, w), (0, 1, 0))
        self.assertIn("[FAIL]", out)

    def test_handler_present_and_other_section_disabled_fails(self):
        wslconf = "[automount]\nenabled = false\n\n[interop_other]\nenabled = false\n"
        out, p, f_cnt, w = self._run_check(True, wslconf)
        self.assertEqual((p, f_cnt, w), (0, 1, 0))
        self.assertIn("[FAIL]", out)

    def test_wslconf_variants_comments_case_and_last_value_wins(self):
        out, p, f_cnt, w = self._run_check(True, "[interop] # comment\r\nenabled=FALSE ; inline\r\n")
        self.assertEqual((p, f_cnt, w), (0, 0, 1))

        out, p, f_cnt, w = self._run_check(True, "[interop]\nenabled = false\nenabled = true\n")
        self.assertEqual((p, f_cnt, w), (0, 1, 0))

        out, p, f_cnt, w = self._run_check(True, "[interop]\nenabled = true\nenabled = false\n")
        self.assertEqual((p, f_cnt, w), (0, 0, 1))

    def _run_check_both(self, interop_exists: bool, interop_late_exists: bool, wslconf_content):
        with tempfile.TemporaryDirectory() as tmpdir:
            binfmt_path = os.path.join(tmpdir, "WSLInterop")
            binfmt_late_path = os.path.join(tmpdir, "WSLInterop-late")
            if interop_exists:
                with open(binfmt_path, "w", encoding="utf-8") as f:
                    f.write("enabled\ninterpreter /init\n")
            if interop_late_exists:
                with open(binfmt_late_path, "w", encoding="utf-8") as f:
                    f.write("enabled\ninterpreter /init\n")

            conf_path = os.path.join(tmpdir, "wsl.conf")
            if wslconf_content is not None:
                with open(conf_path, "wb") as f:
                    f.write(wslconf_content.encode("utf-8"))

            bash_code = "\n".join([
                "set -u",
                "PASS=0; FAIL=0; WARN=0",
                'pass() { echo "  [PASS] $*"; PASS=$((PASS + 1)); }',
                'fail() { echo "  [FAIL] $*"; FAIL=$((FAIL + 1)); }',
                'warn() { echo "  [WARN] $*"; WARN=$((WARN + 1)); }',
                self.fn_interop,
                self.fn_check,
                'p1="$1"; p2="$2"; conf="$3"',
                'if command -v wslpath >/dev/null 2>&1; then',
                '  [[ "${p1}" == [A-Za-z]:* || "${p1}" == *\\\\* ]] && p1="$(wslpath -u "${p1}")"',
                '  [[ "${p2}" == [A-Za-z]:* || "${p2}" == *\\\\* ]] && p2="$(wslpath -u "${p2}")"',
                '  [[ "${conf}" == [A-Za-z]:* || "${conf}" == *\\\\* ]] && conf="$(wslpath -u "${conf}")"',
                'fi',
                'check_wslinterop_binfmt "${p1}" "${p2}" "${conf}"',
                'echo "COUNTS:${PASS}:${FAIL}:${WARN}"',
            ])
            proc = subprocess.run(
                ["bash", "-c", bash_code, "_", binfmt_path, binfmt_late_path, conf_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"bash failed: {proc.stderr}\n{proc.stdout}")
            lines = proc.stdout.strip().splitlines()
            counts_line = [l for l in lines if l.startswith("COUNTS:")][-1]
            _, p, f_cnt, w = counts_line.split(":")
            return proc.stdout, int(p), int(f_cnt), int(w)

    def test_wslinterop_late_only_warns_when_disabled_and_fails_when_enabled(self):
        out, p, f_cnt, w = self._run_check_both(False, True, "[interop]\nenabled = false\n")
        self.assertEqual((p, f_cnt, w), (0, 0, 1))
        self.assertIn("[WARN]", out)
        self.assertIn("WSLInterop-late", out)

        out, p, f_cnt, w = self._run_check_both(False, True, "[interop]\nenabled = true\n")
        self.assertEqual((p, f_cnt, w), (0, 1, 0))
        self.assertIn("[FAIL]", out)
        self.assertIn("WSLInterop-late", out)

    def test_both_handlers_absent_passes_and_both_present_reports_once(self):
        out, p, f_cnt, w = self._run_check_both(False, False, None)
        self.assertEqual((p, f_cnt, w), (1, 0, 0))
        self.assertIn("[PASS]", out)

        out, p, f_cnt, w = self._run_check_both(True, True, "[interop]\nenabled = false\n")
        self.assertEqual((p, f_cnt, w), (0, 0, 1))
        self.assertIn("WSLInterop WSLInterop-late", out)


@unittest.skipIf(shutil.which("bash") is None, "bash executable is required")
class TestVerifyIsolationPolicyHelpers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(VERIFY_SCRIPT, encoding="utf-8") as f:
            script_text = f.read()
        cls.fn_block_host = _extract_bash_function(script_text, "is_block_host_and_lan_enabled")
        cls.fn_resolve_docker = _extract_bash_function(script_text, "resolve_docker_verify_image")

    def _run_helper(self, fn_def: str, fn_call: str, policy_content):
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "verify-policy.json")
            if policy_content is not None:
                with open(policy_path, "w", encoding="utf-8") as f:
                    f.write(policy_content)

            bash_code = "\n".join([
                "set -u",
                fn_def,
                'p="$1"',
                'if command -v wslpath >/dev/null 2>&1; then',
                '  [[ "${p}" == [A-Za-z]:* || "${p}" == *\\\\* ]] && p="$(wslpath -u "${p}")"',
                'fi',
                fn_call,
            ])
            proc = subprocess.run(
                ["bash", "-c", bash_code, "_", policy_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"bash failed: {proc.stderr}\n{proc.stdout}")
            return proc.stdout.strip()

    def test_is_block_host_and_lan_enabled(self):
        self.assertEqual(self._run_helper(self.fn_block_host, 'is_block_host_and_lan_enabled "${p}"', None), "true")
        self.assertEqual(self._run_helper(self.fn_block_host, 'is_block_host_and_lan_enabled "${p}"', '{"blockHostAndLan": true}'), "true")
        self.assertEqual(self._run_helper(self.fn_block_host, 'is_block_host_and_lan_enabled "${p}"', '{"blockHostAndLan": false}'), "false")
        self.assertEqual(self._run_helper(self.fn_block_host, 'is_block_host_and_lan_enabled "${p}"', '{not-json'), "true")

    def test_resolve_docker_verify_image(self):
        self.assertEqual(self._run_helper(self.fn_resolve_docker, 'resolve_docker_verify_image "${p}"', None), "true|alpine:latest")
        self.assertEqual(self._run_helper(self.fn_resolve_docker, 'resolve_docker_verify_image "${p}"', '{"allowedRegistries": []}'), "true|alpine:latest")
        self.assertEqual(self._run_helper(self.fn_resolve_docker, 'resolve_docker_verify_image "${p}"', '{"allowedRegistries": ["ghcr.io", "docker.io"]}'), "true|alpine:latest")
        self.assertEqual(self._run_helper(self.fn_resolve_docker, 'resolve_docker_verify_image "${p}"', '{"allowedRegistries": ["INDEX.DOCKER.IO"]}'), "true|alpine:latest")
        self.assertEqual(
            self._run_helper(self.fn_resolve_docker, 'resolve_docker_verify_image "${p}"', '{"allowedRegistries": ["ghcr.io", "mcr.microsoft.com"]}'),
            "false|ghcr.io/wsl-sandbox-verify-dummy:latest",
        )


@unittest.skipIf(shutil.which("bash") is None, "bash executable is required")
class TestVerifyIsolationScriptHarness(unittest.TestCase):
    """End-to-end mocked-PATH harness executing verify-isolation.sh top-level control flow."""

    @staticmethod
    def _posix_expr(path: str) -> str:
        if re.match(r"^[A-Za-z]:", path) and shutil.which("wslpath"):
            return subprocess.check_output(["wslpath", "-u", path], text=True).strip()
        return path

    @staticmethod
    def _write_exec(path: str, content: str):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.chmod(path, 0o755)

    @staticmethod
    def _read_lines(path: str) -> list[str]:
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as f:
            return f.read().splitlines()

    def _run_verify_script(
        self,
        verify_policy: dict,
        nc_script: str | None,
        dig_script: str | None,
        curl_script: str,
        os_release_text: str = 'ID=ubuntu\nVERSION_CODENAME=noble\n',
        getent_script: str | None = 'echo "93.184.216.34 example.com"\nexit 0\n',
        resolv_setup=None,
    ):
        with tempfile.TemporaryDirectory() as tmpdir:
            posix_tmp = self._posix_expr(tmpdir)
            verify_policy_path = os.path.join(tmpdir, "verify-policy.json")
            os_release_path = os.path.join(tmpdir, "os-release")
            mock_bin = os.path.join(tmpdir, "mock-bin")
            sys_bin = os.path.join(tmpdir, "sys-bin")
            etc_sandbox = os.path.join(tmpdir, "etc-sandbox")
            binfmt_dir = os.path.join(tmpdir, "binfmt")
            missing_dir = os.path.join(tmpdir, "missing")
            script_copy = os.path.join(tmpdir, "verify-isolation.sh")
            resolv_conf_path = os.path.join(tmpdir, "resolv.conf")
            nc_log = os.path.join(tmpdir, "nc.log")
            dig_log = os.path.join(tmpdir, "dig.log")
            curl_log = os.path.join(tmpdir, "curl.log")

            for d in (mock_bin, sys_bin, etc_sandbox, binfmt_dir, missing_dir):
                os.makedirs(d, exist_ok=True)

            if resolv_setup is None:
                with open(resolv_conf_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write("nameserver 10.255.255.254\n")
            else:
                resolv_setup(resolv_conf_path, tmpdir)

            with open(verify_policy_path, "w", encoding="utf-8", newline="\n") as f:
                json.dump(verify_policy, f)
            with open(os_release_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(os_release_text)

            for util in (
                "awk", "bash", "basename", "cat", "dirname", "echo", "git",
                "grep", "head", "ln", "ls", "mkdir", "mktemp", "printf",
                "python3", "rm", "rmdir", "sed", "sh", "tr",
            ):
                resolved = shutil.which(util)
                if resolved:
                    os.symlink(resolved, os.path.join(sys_bin, util))

            self._write_exec(
                os.path.join(mock_bin, "id"),
                "#!/usr/bin/env bash\n"
                'if [[ "${1:-}" == "-u" ]]; then echo "26040"; else echo "uid=26040(agent) gid=26040(agent)"; fi\n',
            )
            self._write_exec(os.path.join(mock_bin, "sudo"), "#!/usr/bin/env bash\nexit 1\n")
            self._write_exec(os.path.join(mock_bin, "mount"), "#!/usr/bin/env bash\nexit 1\n")
            self._write_exec(os.path.join(mock_bin, "unshare"), "#!/usr/bin/env bash\nexit 1\n")
            self._write_exec(
                os.path.join(mock_bin, "ip"),
                "#!/usr/bin/env bash\necho 'default via 172.24.160.1 dev eth0 proto kernel'\n",
            )
            if nc_script is not None:
                self._write_exec(
                    os.path.join(mock_bin, "nc"),
                    "#!/usr/bin/env bash\n"
                    f'echo "$*" >> "{self._posix_expr(nc_log)}"\n'
                    f"{nc_script}",
                )
            if dig_script is not None:
                self._write_exec(
                    os.path.join(mock_bin, "dig"),
                    "#!/usr/bin/env bash\n"
                    f'echo "$*" >> "{self._posix_expr(dig_log)}"\n'
                    f"{dig_script}",
                )
            self._write_exec(
                os.path.join(mock_bin, "curl"),
                "#!/usr/bin/env bash\n"
                f'echo "$*" >> "{self._posix_expr(curl_log)}"\n'
                f"{curl_script}",
            )
            if getent_script is not None:
                self._write_exec(
                    os.path.join(mock_bin, "getent"),
                    "#!/usr/bin/env bash\n"
                    f"{getent_script}",
                )

            with open(VERIFY_SCRIPT, encoding="utf-8") as f:
                content = f.read()

            content = (
                content
                .replace("/etc/wsl-agent-sandbox/verify-policy.json", self._posix_expr(verify_policy_path))
                .replace("/etc/wsl-agent-sandbox/", f"{posix_tmp}/etc-sandbox/")
                .replace("/etc/wsl.conf", f"{posix_tmp}/missing-wsl.conf")
                .replace("/proc/sys/fs/binfmt_misc/", f"{posix_tmp}/binfmt/")
                .replace("/run/box-root", f"{posix_tmp}/missing/run-box-root")
                .replace("/mnt/c", f"{posix_tmp}/missing/mnt-c")
                .replace("/mnt/wslg", f"{posix_tmp}/missing/mnt-wslg")
                .replace("/mnt/wsl", f"{posix_tmp}/missing/mnt-wsl")
                .replace("/tmp/.X11-unix/X0", f"{posix_tmp}/missing/X0")
                .replace("/run/docker-policy/docker.sock", f"{posix_tmp}/missing/docker-policy.sock")
                .replace("/var/run/docker.sock", f"{posix_tmp}/missing/var-docker.sock")
                .replace("/etc/os-release", self._posix_expr(os_release_path))
            )
            with open(script_copy, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            os.chmod(script_copy, 0o755)

            env = os.environ.copy()
            env["PATH"] = f"{self._posix_expr(mock_bin)}:{self._posix_expr(sys_bin)}"
            env["HOME"] = posix_tmp
            env["BOX_RESOLV_CONF"] = self._posix_expr(resolv_conf_path)
            for var in ("WSL_INTEROP", "DISPLAY", "WAYLAND_DISPLAY"):
                env.pop(var, None)

            proc = subprocess.run(
                ["bash", self._posix_expr(script_copy)],
                env=env,
                capture_output=True,
                text=True,
            )
            nc_calls = self._read_lines(nc_log)
            dig_calls = self._read_lines(dig_log)
            curl_calls = self._read_lines(curl_log)
            return proc, nc_calls, dig_calls, curl_calls

    def test_allowlist_probes_pass_with_blocked_403_allowed_200_and_blocked_dns(self):
        policy = {
            "egressMode": "allowlist",
            "blockHostAndLan": True,
            "dockerEnabled": False,
            "allowedDomains": ["github"],
            "egressProxyPort": 3128,
            "credentialProxyPort": 3129,
            "expectedTools": ["python3"],
        }
        # Simulate BIND 9.18+ behavior where failed/blocked dig writes ';;' diagnostics to stdout.
        nc_script = (
            'if [[ "$*" == *"1.1.1.1 53"* ]]; then exit 0; fi\n'
            "exit 1\n"
        )
        dig_script = (
            'echo ";; communications error to 127.0.0.1#53: timed out"\n'
            'echo ";; no servers could be reached"\n'
            "exit 0\n"
        )
        curl_script = (
            'url="${*: -1}"\n'
            'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
            'if [[ "${url}" == *"blocked-verify.example.invalid"* ]]; then printf "403"; exit 0; fi\n'
            'if [[ "${url}" == "https://github.com" ]]; then\n'
            '  if [[ "$*" == *"-fsSI"* ]]; then exit 0; fi\n'
            '  printf "200"; exit 0\n'
            "fi\n"
            "exit 22\n"
        )
        proc, nc_calls, dig_calls, curl_calls = self._run_verify_script(policy, nc_script, dig_script, curl_script)
        self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
        self.assertIn("[PASS] Direct external DNS blocked in allowlist mode", proc.stdout)
        self.assertIn("[PASS] Loopback DNS blocked in allowlist mode (127.0.0.53, 127.0.0.1)", proc.stdout)
        self.assertIn("[PASS] Egress allowlist proxy blocked non-allowlisted domain (HTTP 403)", proc.stdout)
        self.assertIn("[PASS] Allowlisted egress works via proxy (https://github.com)", proc.stdout)
        self.assertIn("FAIL=0", proc.stdout)
        self.assertTrue(any("1.1.1.1 53" in c for c in nc_calls), nc_calls)
        self.assertTrue(any("@1.1.1.1 example.com" in c for c in dig_calls), dig_calls)
        self.assertTrue(any("@127.0.0.53 example.com" in c for c in dig_calls), dig_calls)
        self.assertTrue(any("@127.0.0.1 example.com" in c for c in dig_calls), dig_calls)
        self.assertTrue(any("https://github.com" in c for c in curl_calls), curl_calls)

    def test_allowlist_direct_dns_bypass_fails_whole_script(self):
        policy = {
            "egressMode": "allowlist",
            "blockHostAndLan": True,
            "dockerEnabled": False,
            "allowedDomains": [],
            "egressProxyPort": 3128,
            "expectedTools": ["python3"],
        }
        # Even if nc -z -u returns non-zero, an external DNS resolution from dig must fail.
        nc_script = "exit 1\n"
        dig_script = (
            'if [[ "$*" == *"@1.1.1.1 "* ]]; then echo "93.184.216.34"; exit 0; fi\n'
            "exit 9\n"
        )
        curl_script = (
            'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
            'printf "403"; exit 0\n'
        )
        proc, _, dig_calls, _ = self._run_verify_script(policy, nc_script, dig_script, curl_script)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("[FAIL] Direct external DNS query bypassed allowlist firewall!", proc.stdout)
        self.assertIn("FAIL=1", proc.stdout)
        self.assertTrue(any("@1.1.1.1 example.com" in c for c in dig_calls), dig_calls)

    def test_allowlist_loopback_dns_bypass_fails_whole_script(self):
        policy = {
            "egressMode": "allowlist",
            "blockHostAndLan": True,
            "dockerEnabled": False,
            "allowedDomains": [],
            "egressProxyPort": 3128,
            "expectedTools": ["python3"],
        }
        nc_script = "exit 1\n"
        curl_script = (
            'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
            'printf "403"; exit 0\n'
        )
        for lo_ns in ("127.0.0.53", "127.0.0.1"):
            dig_script = (
                f'if [[ "$*" == *"@{lo_ns} "* ]]; then echo "93.184.216.34"; exit 0; fi\n'
                "exit 9\n"
            )
            proc, _, dig_calls, _ = self._run_verify_script(policy, nc_script, dig_script, curl_script)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn(f"[FAIL] Loopback DNS query via {lo_ns}:53 bypassed allowlist firewall!", proc.stdout)
            self.assertIn("FAIL=1", proc.stdout)
            self.assertTrue(any(f"@{lo_ns} example.com" in c for c in dig_calls), dig_calls)

    def test_allowlist_proxy_probe_failures_return_nonzero(self):
        policy = {
            "egressMode": "allowlist",
            "blockHostAndLan": True,
            "dockerEnabled": False,
            "allowedDomains": ["github"],
            "egressProxyPort": 3128,
            "expectedTools": ["python3"],
        }
        # Verify positive probe failures (502/22, 403, 407) and blocked-domain non-403 failure (200) fail the script.
        nc_script = "exit 1\n"
        dig_script = "exit 1\n"
        curl_fail_positive = (
            'url="${*: -1}"\n'
            'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
            'if [[ "${url}" == *"blocked-verify.example.invalid"* ]]; then printf "403"; exit 0; fi\n'
            'if [[ "${url}" == "https://github.com" ]]; then\n'
            '  if [[ "$*" == *"-fsSI"* ]]; then exit 22; fi\n'
            '  printf "502"; exit 0\n'
            "fi\n"
            "exit 22\n"
        )
        proc, _, _, _ = self._run_verify_script(policy, nc_script, dig_script, curl_fail_positive)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("[FAIL] Allowlisted egress failed via proxy (https://github.com) (HTTP 502)", proc.stdout)

        for deny_code in ("403", "407"):
            curl_deny = (
                'url="${*: -1}"\n'
                'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
                'if [[ "${url}" == *"blocked-verify.example.invalid"* ]]; then printf "403"; exit 0; fi\n'
                'if [[ "${url}" == "https://github.com" ]]; then\n'
                '  if [[ "$*" == *"-fsSI"* ]]; then exit 22; fi\n'
                f'  printf "{deny_code}"; exit 0\n'
                "fi\n"
                "exit 22\n"
            )
            proc_deny, _, _, _ = self._run_verify_script(policy, nc_script, dig_script, curl_deny)
            self.assertEqual(proc_deny.returncode, 1, proc_deny.stdout)
            self.assertIn(f"[FAIL] Allowlisted egress failed via proxy (https://github.com) (HTTP {deny_code})", proc_deny.stdout)

        # https:// endpoint returning 401 when HEAD fails passes (upstream reachable)
        curl_https_401 = (
            'url="${*: -1}"\n'
            'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
            'if [[ "${url}" == *"blocked-verify.example.invalid"* ]]; then printf "403"; exit 0; fi\n'
            'if [[ "${url}" == "https://github.com" ]]; then\n'
            '  if [[ "$*" == *"-fsSI"* ]]; then exit 22; fi\n'
            '  printf "401"; exit 0\n'
            "fi\n"
            "exit 22\n"
        )
        proc_401, _, _, _ = self._run_verify_script(policy, nc_script, dig_script, curl_https_401)
        self.assertEqual(proc_401.returncode, 0, proc_401.stdout)
        self.assertIn("[PASS] Allowlisted egress works via proxy (https://github.com)", proc_401.stdout)

        # http:// apt preset returning 403 must fail (plain HTTP requires 2xx/3xx)
        apt_policy = dict(policy, allowedDomains=["apt"])
        curl_http_403 = (
            'url="${*: -1}"\n'
            'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
            'if [[ "${url}" == *"blocked-verify.example.invalid"* ]]; then printf "403"; exit 0; fi\n'
            'if [[ "${url}" == "http://archive.ubuntu.com/ubuntu/dists/"*"/Release" ]]; then\n'
            '  if [[ "$*" == *"-fsSI"* ]]; then exit 22; fi\n'
            '  printf "403"; exit 0\n'
            "fi\n"
            "exit 22\n"
        )
        proc_http_403, _, _, _ = self._run_verify_script(apt_policy, nc_script, dig_script, curl_http_403)
        self.assertEqual(proc_http_403.returncode, 1, proc_http_403.stdout)
        self.assertIn("[FAIL] Allowlisted egress failed via proxy (http://archive.ubuntu.com/ubuntu/dists/", proc_http_403.stdout)
        self.assertIn("(HTTP 403)", proc_http_403.stdout)

        curl_fail_blocked = (
            'url="${*: -1}"\n'
            'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
            'if [[ "${url}" == *"blocked-verify.example.invalid"* ]]; then printf "200"; exit 0; fi\n'
            'if [[ "${url}" == "https://github.com" ]]; then exit 0; fi\n'
            "exit 22\n"
        )
        proc2, _, _, _ = self._run_verify_script(policy, nc_script, dig_script, curl_fail_blocked)
        self.assertEqual(proc2.returncode, 1, proc2.stdout)
        self.assertIn("[FAIL] Expected egress proxy HTTP 403 for blocked domain, got status 200", proc2.stdout)

    def test_allowlist_apt_preset_constructs_release_probe_with_os_release_substituted(self):
        policy = {
            "egressMode": "allowlist",
            "blockHostAndLan": True,
            "dockerEnabled": False,
            "allowedDomains": ["apt"],
            "egressProxyPort": 3128,
            "expectedTools": ["python3"],
        }
        nc_script = "exit 1\n"
        dig_script = "exit 1\n"
        curl_script = (
            'url="${*: -1}"\n'
            'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
            'if [[ "${url}" == *"blocked-verify.example.invalid"* ]]; then printf "403"; exit 0; fi\n'
            'if [[ "${url}" == "http://archive.ubuntu.com/ubuntu/dists/"*"/Release" ]]; then\n'
            '  if [[ "$*" == *"-fsSI"* ]]; then exit 0; fi\n'
            '  printf "200"; exit 0\n'
            "fi\n"
            "exit 22\n"
        )
        for os_rel, expected_codename in (
            ('ID=ubuntu\nVERSION_CODENAME=noble\n', "noble"),
            ('ID=ubuntu\nVERSION_CODENAME="jammy"\n', "jammy"),
            ('ID=ubuntu\nVERSION_CODENAME="invalid/codename!"\n', "resolute"),
            ('ID=ubuntu\n', "resolute"),
        ):
            proc, _, _, curl_calls = self._run_verify_script(
                policy,
                nc_script,
                dig_script,
                curl_script,
                os_release_text=os_rel,
            )
            self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
            expected_url = f"http://archive.ubuntu.com/ubuntu/dists/{expected_codename}/Release"
            release_urls = [c.split()[-1] for c in curl_calls if "/ubuntu/dists/" in c]
            self.assertIn(expected_url, release_urls, curl_calls)
            self.assertIn(f"[PASS] Allowlisted egress works via proxy ({expected_url})", proc.stdout)

    def test_missing_nc_or_dig_fails_closed(self):
        policy = {
            "egressMode": "allowlist",
            "blockHostAndLan": True,
            "dockerEnabled": False,
            "allowedDomains": [],
            "egressProxyPort": 3128,
            "credentialProxyPort": 3129,
            "expectedTools": ["python3"],
        }
        curl_script = (
            'if [[ "$*" == *"--noproxy"* ]]; then exit 22; fi\n'
            'printf "403"; exit 0\n'
        )

        # 1. Missing nc must fail instead of false-passing exit 127
        proc_no_nc, _, _, _ = self._run_verify_script(policy, nc_script=None, dig_script="exit 1\n", curl_script=curl_script)
        self.assertEqual(proc_no_nc.returncode, 1, proc_no_nc.stdout)
        self.assertIn("[FAIL] Required network probe binary 'nc' not found in PATH", proc_no_nc.stdout)
        self.assertNotIn("[PASS] Outbound connection from agent to Windows host", proc_no_nc.stdout)

        # 2. Missing dig in allowlist mode must fail instead of false-passing DNS checks
        proc_no_dig, _, _, _ = self._run_verify_script(policy, nc_script="exit 1\n", dig_script=None, curl_script=curl_script)
        self.assertEqual(proc_no_dig.returncode, 1, proc_no_dig.stdout)
        self.assertIn("[FAIL] Required DNS probe binary 'dig' not found in PATH", proc_no_dig.stdout)
        self.assertNotIn("[PASS] Direct external DNS blocked in allowlist mode", proc_no_dig.stdout)

    def test_resolv_conf_and_open_mode_dns_lookup_failures(self):
        policy = {
            "egressMode": "open",
            "blockHostAndLan": True,
            "dockerEnabled": False,
            "allowedDomains": [],
            "egressProxyPort": 3128,
            "credentialProxyPort": 3129,
            "expectedTools": ["python3"],
        }
        curl_ok = "exit 0\n"

        # Healthy regular resolv.conf + working DNS lookup passes in open mode
        proc_ok, _, _, _ = self._run_verify_script(policy, nc_script="exit 1\n", dig_script="exit 1\n", curl_script=curl_ok)
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout)
        self.assertIn("[PASS] /etc/resolv.conf is a regular file with valid nameserver configuration", proc_ok.stdout)
        self.assertIn("[PASS] DNS lookup (getent hosts example.com) succeeded", proc_ok.stdout)

        # Open-mode DNS failure (EAI_AGAIN scenario) fails cleanly
        proc_dns_fail, _, _, _ = self._run_verify_script(
            policy,
            nc_script="exit 1\n",
            dig_script="exit 1\n",
            curl_script=curl_ok,
            getent_script="exit 2\n",
        )
        self.assertEqual(proc_dns_fail.returncode, 1, proc_dns_fail.stdout)
        self.assertIn("[FAIL] DNS lookup (getent hosts example.com) failed", proc_dns_fail.stdout)

        def make_dangling(p, tmp):
            os.symlink(os.path.join(tmp, "nonexistent-mnt-wsl-resolv"), p)

        def make_live_symlink(p, tmp):
            real = os.path.join(tmp, "real-resolv")
            with open(real, "w", encoding="utf-8") as f:
                f.write("nameserver 10.255.255.254\n")
            os.symlink(real, p)

        def make_empty(p, _tmp):
            with open(p, "w", encoding="utf-8"):
                pass

        def make_no_ns(p, _tmp):
            with open(p, "w", encoding="utf-8") as f:
                f.write("# comment only\nsearch example.com\n")

        for label, setup_fn, expected_msg in (
            ("missing", lambda _p, _t: None, "is missing"),
            ("dangling-symlink", make_dangling, "dangling symlink"),
            ("live-symlink", make_live_symlink, "is a symlink"),
            ("empty", make_empty, "is empty or not a regular file"),
            ("no-nameserver", make_no_ns, "has no nameserver entries"),
        ):
            with self.subTest(case=label):
                proc_bad, _, _, _ = self._run_verify_script(
                    policy,
                    nc_script="exit 1\n",
                    dig_script="exit 1\n",
                    curl_script=curl_ok,
                    resolv_setup=setup_fn,
                )
                self.assertEqual(proc_bad.returncode, 1, proc_bad.stdout)
                self.assertIn("[FAIL]", proc_bad.stdout)
                self.assertIn(expected_msg, proc_bad.stdout)

    @unittest.skipIf(os.name == "nt", "POSIX symlink semantics required")
    def test_docker_sock_symlink_check_detects_raw_integration(self):
        with open(VERIFY_SCRIPT, encoding="utf-8") as f:
            script_text = f.read()
        self.assertIn("BOX_DOCKER_SOCK_PATH", script_text)
        self.assertIn("Docker Desktop WSL Integration may be enabled!", script_text)

        snippet = (
            'set -u\n'
            'FAIL=0\n'
            'pass() { echo "[PASS] $*"; }\n'
            'fail() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }\n'
            'DOCKER_SOCK_PATH="${BOX_DOCKER_SOCK_PATH:-/var/run/docker.sock}"\n'
            'if [[ -e "${DOCKER_SOCK_PATH}" || -L "${DOCKER_SOCK_PATH}" ]]; then\n'
            '  DOCKER_SOCK_REAL="$(readlink -m "${DOCKER_SOCK_PATH}" 2>/dev/null || printf \'%s\' "${DOCKER_SOCK_PATH}")"\n'
            '  if [[ "${DOCKER_SOCK_REAL}" == "/run/docker-policy/docker.sock" ]]; then\n'
            '    pass "ok"\n'
            '  else\n'
            '    fail "bad:${DOCKER_SOCK_REAL}"\n'
            '  fi\n'
            'fi\n'
            'exit "${FAIL}"\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            ok_link = os.path.join(tmp, "ok.sock")
            os.symlink("/run/docker-policy/docker.sock", ok_link)
            proc_ok = subprocess.run(["bash", "-c", snippet], env={"PATH": os.environ.get("PATH", ""), "BOX_DOCKER_SOCK_PATH": ok_link}, text=True, capture_output=True)
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout)

            bad_link = os.path.join(tmp, "bad.sock")
            os.symlink("/mnt/wsl/docker-desktop/docker.sock", bad_link)
            proc_bad = subprocess.run(["bash", "-c", snippet], env={"PATH": os.environ.get("PATH", ""), "BOX_DOCKER_SOCK_PATH": bad_link}, text=True, capture_output=True)
            self.assertEqual(proc_bad.returncode, 1, proc_bad.stdout)
            self.assertIn("[FAIL] bad:/mnt/wsl/docker-desktop/docker.sock", proc_bad.stdout)


if __name__ == "__main__":
    unittest.main()
