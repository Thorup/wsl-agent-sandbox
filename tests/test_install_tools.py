import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

try:
    import jsonschema
except ImportError:
    jsonschema = None

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL_SCRIPT = os.path.join(REPO_ROOT, "scripts", "linux", "install-tools.sh")
UPGRADE_SCRIPT = os.path.join(REPO_ROOT, "scripts", "linux", "upgrade-tools.sh")
SCHEMA_PATH = os.path.join(REPO_ROOT, "box.schema.json")


def _extract_bash_function(script_text: str, name: str) -> str:
    pattern = re.compile(rf"^{re.escape(name)}\(\)\s*\{{.*?^\}}", re.MULTILINE | re.DOTALL)
    match = pattern.search(script_text)
    if not match:
        raise AssertionError(f"Could not find bash function {name}() in {INSTALL_SCRIPT}")
    return match.group(0)


class TestDotnetChannelsSchema(unittest.TestCase):
    def test_schema_validates_dotnet_channels(self):
        if jsonschema is None:
            if os.environ.get("WSL_BOX_ALLOW_NO_JSONSCHEMA") == "1":
                self.skipTest("jsonschema package not installed (WSL_BOX_ALLOW_NO_JSONSCHEMA=1)")
            self.fail(
                "jsonschema package is required (install via 'pip install jsonschema', "
                "or set WSL_BOX_ALLOW_NO_JSONSCHEMA=1 for minimal environments)"
            )
        with open(SCHEMA_PATH, encoding="utf-8") as f:
            schema = json.load(f)
        with open(os.path.join(REPO_ROOT, "box.json"), encoding="utf-8") as f:
            base_cfg = json.load(f)

        valid_cfg = json.loads(json.dumps(base_cfg))
        valid_cfg["packages"]["dotnetChannels"] = ["8.0", "9.0"]
        jsonschema.validate(instance=valid_cfg, schema=schema)

        for bad in (["8"], ["8.0.1"], ["LTS"], ["8.0", "8.0"], "8.0"):
            bad_cfg = json.loads(json.dumps(base_cfg))
            bad_cfg["packages"]["dotnetChannels"] = bad
            with self.assertRaises(jsonschema.ValidationError, msg=f"Expected failure for {bad!r}"):
                jsonschema.validate(instance=bad_cfg, schema=schema)


@unittest.skipIf(shutil.which("bash") is None, "bash executable is required")
class TestInstallDotnetToolchains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(INSTALL_SCRIPT, encoding="utf-8") as f:
            script_text = f.read()
        cls.fn_install = _extract_bash_function(script_text, "install_dotnet_toolchains")

    def _run_install(self, policy: dict, initial_sdks=None):
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "policy.json")
            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump(policy, f)

            install_dir = os.path.join(tmpdir, "dotnet")
            bin_link = os.path.join(tmpdir, "bin-dotnet")
            mock_bin_dir = os.path.join(tmpdir, "mock-bin")
            os.makedirs(mock_bin_dir, exist_ok=True)
            curl_log = os.path.join(tmpdir, "curl.log")
            installer_log = os.path.join(tmpdir, "installer.log")
            sdks_file = os.path.join(tmpdir, "sdks.txt")

            if initial_sdks:
                os.makedirs(install_dir, exist_ok=True)
                with open(sdks_file, "w", encoding="utf-8") as f:
                    for sdk in initial_sdks:
                        f.write(f"{sdk} [{install_dir}/sdk]\n")
                self._write_mock_dotnet(os.path.join(install_dir, "dotnet"), sdks_file)

            # Mock installer script downloaded by curl
            mock_installer_src = os.path.join(tmpdir, "mock-dotnet-install.sh")
            with open(mock_installer_src, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    f'echo "$*" >> "{self._posix_expr(installer_log)}"\n'
                    'channel=""\n'
                    'dest=""\n'
                    'while [[ $# -gt 0 ]]; do\n'
                    '  case "$1" in\n'
                    '    --channel) channel="$2"; shift 2 ;;\n'
                    '    --install-dir) dest="$2"; shift 2 ;;\n'
                    '    *) shift ;;\n'
                    '  esac\n'
                    'done\n'
                    'mkdir -p "${dest}"\n'
                    'if [[ "${channel}" == "LTS" ]]; then ver="10.0.404"; else ver="${channel}.100"; fi\n'
                    f'echo "${{ver}} [${{dest}}/sdk]" >> "{self._posix_expr(sdks_file)}"\n'
                    'cat > "${dest}/dotnet" <<\'DOTNETEOF\'\n'
                    '#!/usr/bin/env bash\n'
                    'if [[ "${1:-}" == "--version" ]]; then echo "10.0.404"; exit 0; fi\n'
                    f'if [[ "${{1:-}}" == "--list-sdks" ]]; then cat "{self._posix_expr(sdks_file)}" 2>/dev/null || true; exit 0; fi\n'
                    'DOTNETEOF\n'
                    'chmod +x "${dest}/dotnet"\n'
                )

            mock_curl = os.path.join(mock_bin_dir, "curl")
            with open(mock_curl, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    f'echo "$*" >> "{self._posix_expr(curl_log)}"\n'
                    'out=""\n'
                    'while [[ $# -gt 0 ]]; do\n'
                    '  case "$1" in\n'
                    '    -o) out="$2"; shift 2 ;;\n'
                    '    *) shift ;;\n'
                    '  esac\n'
                    'done\n'
                    f'cp "{self._posix_expr(mock_installer_src)}" "${{out}}"\n'
                )
            os.chmod(mock_curl, 0o755)

            bash_code = "\n".join([
                "set -euo pipefail",
                'log() { echo "[install-tools] $*"; }',
                self.fn_install,
                'p_policy="$1"; p_dir="$2"; p_link="$3"; p_mock="$4"',
                'if command -v wslpath >/dev/null 2>&1; then',
                '  for v in p_policy p_dir p_link p_mock; do',
                '    if [[ "${!v}" == [A-Za-z]:* || "${!v}" == *\\\\* ]]; then',
                '      printf -v "$v" "%s" "$(wslpath -u "${!v}")"',
                '    fi',
                '  done',
                'fi',
                'export PATH="${p_mock}:${PATH}"',
                'install_dotnet_toolchains "${p_policy}" "${p_dir}" "${p_link}" "https://example.invalid/dotnet-install.sh"',
            ])
            proc = subprocess.run(
                ["bash", "-c", bash_code, "_", policy_path, install_dir, bin_link, mock_bin_dir],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
            curl_calls = []
            if os.path.exists(curl_log):
                with open(curl_log, encoding="utf-8") as f:
                    curl_calls = f.read().splitlines()
            installer_calls = []
            if os.path.exists(installer_log):
                with open(installer_log, encoding="utf-8") as f:
                    installer_calls = f.read().splitlines()
            return proc.stdout + proc.stderr, curl_calls, installer_calls

    @staticmethod
    def _posix_expr(path: str) -> str:
        if re.match(r"^[A-Za-z]:", path) and shutil.which("wslpath"):
            return subprocess.check_output(["wslpath", "-u", path], text=True).strip()
        return path

    def _write_mock_dotnet(self, path: str, sdks_file: str):
        posix_sdks = self._posix_expr(sdks_file)
        with open(path, "w", encoding="utf-8") as f:
            f.write(
                "#!/usr/bin/env bash\n"
                'if [[ "${1:-}" == "--version" ]]; then echo "10.0.404"; exit 0; fi\n'
                f'if [[ "${{1:-}}" == "--list-sdks" ]]; then cat "{posix_sdks}" 2>/dev/null || true; exit 0; fi\n'
            )
        os.chmod(path, 0o755)

    def test_fresh_install_lts_plus_channels_downloads_installer_once(self):
        out, curl_calls, installer_calls = self._run_install(
            {"packages": {"installDotnetSdk": True, "dotnetChannels": ["8.0", "9.0"]}}
        )
        self.assertEqual(len(curl_calls), 1, f"Expected single download, got {curl_calls}")
        self.assertEqual(len(installer_calls), 3, installer_calls)
        self.assertIn("--channel LTS ", installer_calls[0])
        self.assertIn("--channel 8.0 ", installer_calls[1])
        self.assertIn("--channel 9.0 ", installer_calls[2])
        self.assertIn("Installed .NET SDK channel 8.0.", out)

    def test_idempotent_when_channels_already_installed(self):
        out, curl_calls, installer_calls = self._run_install(
            {"packages": {"installDotnetSdk": True, "dotnetChannels": ["8.0"]}},
            initial_sdks=["8.0.428", "10.0.404"],
        )
        self.assertEqual(curl_calls, [])
        self.assertEqual(installer_calls, [])
        self.assertNotIn("Installing additional", out)

    def test_prefix_matching_does_not_collide_between_8_and_18_or_8_00(self):
        _, curl_calls, installer_calls = self._run_install(
            {"packages": {"installDotnetSdk": True, "dotnetChannels": ["8.0"]}},
            initial_sdks=["10.0.404", "18.0.100", "8.00.100"],
        )
        self.assertEqual(len(curl_calls), 1)
        self.assertEqual(len(installer_calls), 1)
        self.assertIn("--channel 8.0 ", installer_calls[0])

    def test_invalid_channels_warn_and_skip_without_blocking_valid_channels(self):
        out, curl_calls, installer_calls = self._run_install(
            {"packages": {"installDotnetSdk": True, "dotnetChannels": ["8", "8.0.1", "LTS", "", "8.0"]}},
            initial_sdks=["10.0.404"],
        )
        self.assertEqual(len(curl_calls), 1)
        self.assertEqual(len(installer_calls), 1)
        self.assertIn("--channel 8.0 ", installer_calls[0])
        self.assertEqual(out.count("WARN: skipping invalid packages.dotnetChannels entry"), 4, out)


@unittest.skipIf(shutil.which("bash") is None, "bash executable is required")
class TestInstallAndUpgradeHelpers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(INSTALL_SCRIPT, encoding="utf-8") as f:
            cls.install_text = f.read()
        with open(UPGRADE_SCRIPT, encoding="utf-8") as f:
            cls.upgrade_text = f.read()

    @staticmethod
    def _posix_expr(path: str) -> str:
        if re.match(r"^[A-Za-z]:", path) and shutil.which("wslpath"):
            return subprocess.check_output(["wslpath", "-u", path], text=True).strip()
        return path

    def test_terraform_suite_falls_back_to_noble_when_release_missing(self):
        fn_tf = _extract_bash_function(self.install_text, "resolve_terraform_suite")
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = os.path.join(tmpdir, "mock-bin")
            os.makedirs(mock_bin, exist_ok=True)
            curl_log = os.path.join(tmpdir, "curl.log")
            mock_curl = os.path.join(mock_bin, "curl")
            with open(mock_curl, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    f'echo "$*" >> "{self._posix_expr(curl_log)}"\n'
                    'if [[ "$*" == *"/dists/resolute/Release"* ]]; then exit 22; fi\n'
                    "exit 0\n"
                )
            os.chmod(mock_curl, 0o755)
            bash_code = "\n".join([
                "set -euo pipefail",
                'log() { echo "[install-tools] $*" >&2; }',
                fn_tf,
                'p_mock="$1"',
                'if command -v wslpath >/dev/null 2>&1 && [[ "${p_mock}" == [A-Za-z]:* || "${p_mock}" == *\\\\* ]]; then p_mock="$(wslpath -u "${p_mock}")"; fi',
                'export PATH="${p_mock}:${PATH}"',
                'suite="$(resolve_terraform_suite resolute)"',
                'echo "SUITE=${suite}"',
            ])
            proc = subprocess.run(["bash", "-c", bash_code, "_", mock_bin], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("SUITE=noble", proc.stdout)
            self.assertIn("falling back to 'noble'", proc.stderr)

    def test_github_release_redirect_fallback_and_helm_primary(self):
        fn_gh = _extract_bash_function(self.install_text, "fetch_github_latest_json")
        fn_helm = _extract_bash_function(self.install_text, "resolve_helm_latest_version")
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = os.path.join(tmpdir, "mock-bin")
            os.makedirs(mock_bin, exist_ok=True)
            curl_log = os.path.join(tmpdir, "curl.log")
            mock_curl = os.path.join(mock_bin, "curl")
            with open(mock_curl, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    f'echo "$*" >> "{self._posix_expr(curl_log)}"\n'
                    'url="${*: -1}"\n'
                    'if [[ "${url}" == *"api.github.com"* ]]; then exit 22; fi\n'
                    'if [[ "${url}" == *"/releases/latest" ]]; then echo "https://github.com/UpCloudLtd/upcloud-cli/releases/tag/v3.37.0"; exit 0; fi\n'
                    'if [[ "${url}" == *"/releases/expanded_assets/v3.37.0" ]]; then\n'
                    '  cat <<\'HTML\'\n'
                    '<a href="/UpCloudLtd/upcloud-cli/releases/download/v3.37.0/upcloud-cli_3.37.0_linux_x86_64.tar.gz">tgz</a>\n'
                    '<a href="/UpCloudLtd/upcloud-cli/releases/download/v3.37.0/checksums.txt">sha</a>\n'
                    'HTML\n'
                    '  exit 0\n'
                    'fi\n'
                    'if [[ "${url}" == "https://get.helm.sh/helm-latest-version" ]]; then echo "v4.3.2"; exit 0; fi\n'
                    'exit 1\n'
                )
            os.chmod(mock_curl, 0o755)
            bash_code = "\n".join([
                "set -euo pipefail",
                fn_gh,
                fn_helm,
                'p_mock="$1"',
                'if command -v wslpath >/dev/null 2>&1 && [[ "${p_mock}" == [A-Za-z]:* || "${p_mock}" == *\\\\* ]]; then p_mock="$(wslpath -u "${p_mock}")"; fi',
                'export PATH="${p_mock}:${PATH}"',
                'unset GITHUB_TOKEN || true',
                'json_out="$(fetch_github_latest_json "UpCloudLtd/upcloud-cli")"',
                'helm_ver="$(resolve_helm_latest_version)"',
                'printf "JSON=%s\nHELM=%s\n" "${json_out}" "${helm_ver}"',
            ])
            proc = subprocess.run(["bash", "-c", bash_code, "_", mock_bin], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("HELM=v4.3.2", proc.stdout)
            json_line = next(l for l in proc.stdout.splitlines() if l.startswith("JSON="))
            parsed = json.loads(json_line[5:])
            self.assertEqual(parsed["tag_name"], "v3.37.0")
            names = {a["name"] for a in parsed["assets"]}
            self.assertEqual(names, {"upcloud-cli_3.37.0_linux_x86_64.tar.gz", "checksums.txt"})
            with open(curl_log, encoding="utf-8") as f:
                calls = f.read()
            self.assertIn("expanded_assets/v3.37.0", calls)
            self.assertIn("get.helm.sh/helm-latest-version", calls)

    def test_upgrade_tools_scopes_pnpm_and_upgrades_aws_and_dotnet(self):
        # Verify pnpm is in toolchains scope and NOT in agents scope
        agents_block = re.search(r'if has_scope "agents"; then(.*?)\nfi', self.upgrade_text, re.DOTALL)
        toolchains_block = re.search(r'if has_scope "toolchains"; then(.*?)\nif \[\[ "\$\{#BEFORE_VERSIONS\[@\]\}"', self.upgrade_text, re.DOTALL)
        self.assertIsNotNone(agents_block)
        self.assertIsNotNone(toolchains_block)
        self.assertNotIn("pnpm", agents_block.group(1))
        self.assertIn("pnpm", toolchains_block.group(1))
        self.assertIn("upgrade_aws_cli", toolchains_block.group(1))
        self.assertIn("upgrade_dotnet_toolchains", toolchains_block.group(1))

        fn_verify_aws = _extract_bash_function(self.upgrade_text, "verify_aws_cli_zip_sig")
        fn_aws = _extract_bash_function(self.upgrade_text, "upgrade_aws_cli")
        fn_dotnet = _extract_bash_function(self.upgrade_text, "upgrade_dotnet_toolchains")
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "policy.json")
            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump({"packages": {"dotnetChannels": ["8.0", "bad"]}}, f)

            mock_bin = os.path.join(tmpdir, "mock-bin")
            aws_dir = os.path.join(tmpdir, "aws-cli")
            dotnet_dir = os.path.join(tmpdir, "dotnet")
            os.makedirs(mock_bin, exist_ok=True)
            os.makedirs(aws_dir, exist_ok=True)
            os.makedirs(dotnet_dir, exist_ok=True)
            aws_log = os.path.join(tmpdir, "aws.log")
            dotnet_log = os.path.join(tmpdir, "dotnet.log")

            # Mock aws binary
            with open(os.path.join(mock_bin, "aws"), "w", encoding="utf-8") as f:
                f.write("#!/usr/bin/env bash\necho 'aws-cli/2.15.0 Python/3.11'\n")
            os.chmod(os.path.join(mock_bin, "aws"), 0o755)

            # Mock gpg binary
            with open(os.path.join(mock_bin, "gpg"), "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    'if [[ "$*" == *"--list-keys"* ]]; then echo "fpr:::::::::FB5DB77FD5C118B80511ADA8A6310ACC4672475C:"; exit 0; fi\n'
                    "exit 0\n"
                )
            os.chmod(os.path.join(mock_bin, "gpg"), 0o755)

            # Mock dotnet binary
            with open(os.path.join(dotnet_dir, "dotnet"), "w", encoding="utf-8") as f:
                f.write("#!/usr/bin/env bash\necho '8.0.428 [/usr/local/share/dotnet/sdk]'\n")
            os.chmod(os.path.join(dotnet_dir, "dotnet"), 0o755)

            # Mock unzip + curl
            with open(os.path.join(mock_bin, "unzip"), "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    'dest="${*: -1}"\n'
                    'mkdir -p "${dest}/aws"\n'
                    'cat > "${dest}/aws/install" <<\'INST\'\n'
                    "#!/usr/bin/env bash\n"
                    f'echo "$*" >> "{self._posix_expr(aws_log)}"\n'
                    "INST\n"
                    'chmod +x "${dest}/aws/install"\n'
                )
            os.chmod(os.path.join(mock_bin, "unzip"), 0o755)

            with open(os.path.join(mock_bin, "curl"), "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    'args="$*"\n'
                    'out=""\n'
                    'while [[ $# -gt 0 ]]; do\n'
                    '  case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac\n'
                    'done\n'
                    'if [[ "${args}" == *"dotnet-install"* ]]; then\n'
                    '  cat > "${out}" <<\'DINST\'\n'
                    "#!/usr/bin/env bash\n"
                    f'echo "$*" >> "{self._posix_expr(dotnet_log)}"\n'
                    "DINST\n"
                    '  chmod +x "${out}"\n'
                    'else\n'
                    '  touch "${out}"\n'
                    'fi\n'
                )
            os.chmod(os.path.join(mock_bin, "curl"), 0o755)

            bash_code = "\n".join([
                "set -euo pipefail",
                "declare -A BEFORE_VERSIONS=()",
                "declare -A AFTER_VERSIONS=()",
                'log() { echo "[upgrade] $*"; }',
                'record_ver() { local n="$1" c="$2" p="$3"; local v; v="$(bash -c "${c}" 2>/dev/null | head -n 1 || true)"; if [[ "${p}" == "before" ]]; then BEFORE_VERSIONS["${n}"]="${v}"; else AFTER_VERSIONS["${n}"]="${v}"; fi; }',
                fn_verify_aws,
                fn_aws,
                fn_dotnet,
                'p_policy="$1"; p_aws="$2"; p_dotnet="$3"; p_mock="$4"',
                'if command -v wslpath >/dev/null 2>&1; then',
                '  for v in p_policy p_aws p_dotnet p_mock; do',
                '    if [[ "${!v}" == [A-Za-z]:* || "${!v}" == *\\\\* ]]; then printf -v "$v" "%s" "$(wslpath -u "${!v}")"; fi',
                '  done',
                'fi',
                'export PATH="${p_mock}:${PATH}"',
                'upgrade_aws_cli "${p_aws}" "${p_mock}" "amd64"',
                'upgrade_dotnet_toolchains "${p_policy}" "${p_dotnet}" "https://example.invalid/dotnet-install.sh"',
            ])
            proc = subprocess.run(
                ["bash", "-c", bash_code, "_", policy_path, aws_dir, dotnet_dir, mock_bin],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
            with open(aws_log, encoding="utf-8") as f:
                aws_calls = f.read()
            self.assertIn("--update", aws_calls)
            with open(dotnet_log, encoding="utf-8") as f:
                dotnet_calls = f.read().splitlines()
            self.assertEqual(len(dotnet_calls), 2, dotnet_calls)
            self.assertIn("--channel LTS ", dotnet_calls[0])
            self.assertIn("--channel 8.0 ", dotnet_calls[1])
            self.assertIn("WARN: skipping invalid packages.dotnetChannels entry 'bad'", proc.stdout)

    def test_no_global_exit_trap_clobber_in_install_or_upgrade_scripts(self):
        self.assertNotIn("trap - EXIT", self.install_text)
        self.assertNotIn("trap - EXIT", self.upgrade_text)
        self.assertIn("\ntrap restore_maintenance_egress EXIT\n", self.upgrade_text)

        # Every trap ... EXIT in install-tools.sh must be indented inside a subshell, never top-level.
        for line in self.install_text.splitlines():
            if "trap " in line and "EXIT" in line:
                self.assertTrue(
                    line.startswith("    "),
                    f"Expected subshell-indented EXIT trap in install-tools.sh, got: {line!r}",
                )

    def test_install_dotnet_toolchains_preserves_caller_exit_trap(self):
        fn_install = _extract_bash_function(self.install_text, "install_dotnet_toolchains")
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "policy.json")
            dotnet_dir = os.path.join(tmpdir, "dotnet")
            os.makedirs(dotnet_dir, exist_ok=True)
            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump({"packages": {"installDotnetSdk": True, "dotnetChannels": ["8.0"]}}, f)
            with open(os.path.join(dotnet_dir, "dotnet"), "w", encoding="utf-8") as f:
                f.write("#!/usr/bin/env bash\necho '8.0.428 [/tmp/sdk]'\n")
            os.chmod(os.path.join(dotnet_dir, "dotnet"), 0o755)

            bash_code = "\n".join([
                "set -euo pipefail",
                'log() { echo "[install-tools] $*"; }',
                "trap 'echo OUTER_EXIT_FIRED' EXIT",
                fn_install,
                'p_policy="$1"; p_dir="$2"; p_link="$3"',
                'if command -v wslpath >/dev/null 2>&1; then',
                '  for v in p_policy p_dir p_link; do',
                '    if [[ "${!v}" == [A-Za-z]:* || "${!v}" == *\\\\* ]]; then printf -v "$v" "%s" "$(wslpath -u "${!v}")"; fi',
                '  done',
                'fi',
                'install_dotnet_toolchains "${p_policy}" "${p_dir}" "${p_link}" "https://example.invalid/dotnet-install.sh"',
            ])
            proc = subprocess.run(
                ["bash", "-c", bash_code, "_", policy_path, dotnet_dir, os.path.join(tmpdir, "bin-dotnet")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
            self.assertIn("OUTER_EXIT_FIRED", proc.stdout)

    def _symlink_sys_bin(self, sys_bin: str):
        for util in (
            "awk", "bash", "cat", "chmod", "chown", "cp", "dirname", "echo", "env",
            "find", "grep", "gzip", "head", "ln", "mkdir", "mktemp", "mv",
            "printf", "python3", "readlink", "rm", "sed", "sh", "sha256sum", "tail",
            "tar", "touch", "tr", "uname", "wc",
        ):
            resolved = shutil.which(util)
            if resolved:
                os.symlink(resolved, os.path.join(sys_bin, util))

    def _run_upgrade_kubectl_harness(self, fail_download: bool, with_bash_env_proxy: bool = False):
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "policy.json")
            hardening_stub = os.path.join(tmpdir, "box-hardening.sh")
            hardening_log = os.path.join(tmpdir, "hardening.log")
            env_log = os.path.join(tmpdir, "env.log")
            profile_script = os.path.join(tmpdir, "99-agent-box.sh")
            work_tmp = os.path.join(tmpdir, "work-tmp")
            mock_bin = os.path.join(tmpdir, "mock-bin")
            sys_bin = os.path.join(tmpdir, "sys-bin")
            kubectl_dest = os.path.join(tmpdir, "installed-kubectl")
            upgrade_copy = os.path.join(tmpdir, "upgrade-tools.sh")
            for d in (work_tmp, mock_bin, sys_bin):
                os.makedirs(d, exist_ok=True)

            posix_env_log = self._posix_expr(env_log)
            posix_profile = self._posix_expr(profile_script)

            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump({"agentUser": {"name": "agent"}, "packages": {"dotnetChannels": []}}, f)
            with open(profile_script, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    f'export BASH_ENV="{posix_profile}"\n'
                    'export HTTP_PROXY="http://127.0.0.1:3128"\n'
                    'export HTTPS_PROXY="http://127.0.0.1:3128"\n'
                    'export http_proxy="http://127.0.0.1:3128"\n'
                    'export https_proxy="http://127.0.0.1:3128"\n'
                )
            with open(hardening_stub, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    f'echo "open=${{BOX_MAINTENANCE_EGRESS_OPEN:-0}}" >> "{self._posix_expr(hardening_log)}"\n'
                )
            os.chmod(hardening_stub, 0o755)

            self._symlink_sys_bin(sys_bin)

            with open(os.path.join(mock_bin, "install"), "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    'src="${*: -2:1}"\n'
                    'dst="${*: -1}"\n'
                    'cp "${src}" "${dst}"\n'
                    'chmod 0755 "${dst}"\n'
                )
            with open(os.path.join(mock_bin, "id"), "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/usr/bin/env bash\necho 0\n")
            with open(os.path.join(mock_bin, "dpkg"), "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/usr/bin/env bash\necho amd64\n")
            with open(os.path.join(mock_bin, "apt-get"), "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/usr/bin/env bash\nexit 0\n")
            with open(os.path.join(mock_bin, "systemctl"), "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/usr/bin/env bash\nexit 0\n")
            with open(os.path.join(mock_bin, "su"), "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    'cmd="${*: -1}"\n'
                    f'source "{posix_profile}"\n'
                    'bash -c "${cmd}"\n'
                )
            with open(os.path.join(mock_bin, "kubectl"), "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    f'if [[ -x "{self._posix_expr(kubectl_dest)}" ]]; then exec "{self._posix_expr(kubectl_dest)}" "$@"; fi\n'
                    "echo '  gitVersion: v1.30.0'\n"
                )
            with open(os.path.join(mock_bin, "curl"), "w", encoding="utf-8", newline="\n") as f:
                env_rec = f'echo "curl|${{BASH_ENV:-}}|${{HTTP_PROXY:-}}|${{HTTPS_PROXY:-}}|${{http_proxy:-}}|${{https_proxy:-}}" >> "{posix_env_log}"\n'
                if fail_download:
                    f.write(
                        "#!/usr/bin/env bash\n"
                        f"{env_rec}"
                        'url="${*: -1}"\n'
                        'if [[ "${url}" == *"stable.txt"* ]]; then echo "v1.31.0"; exit 0; fi\n'
                        "exit 22\n"
                    )
                else:
                    f.write(
                        "#!/usr/bin/env bash\n"
                        "set -euo pipefail\n"
                        f"{env_rec}"
                        'url="${*: -1}"\n'
                        'out=""\n'
                        'while [[ $# -gt 0 ]]; do\n'
                        '  case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac\n'
                        "done\n"
                        f'payload_file="{self._posix_expr(os.path.join(tmpdir, "kubectl-payload"))}"\n'
                        'cat > "${payload_file}" <<\'KUBE\'\n'
                        "#!/usr/bin/env bash\n"
                        "echo '  gitVersion: v1.31.0'\n"
                        "KUBE\n"
                        'if [[ "${url}" == *"stable.txt"* ]]; then echo "v1.31.0"; exit 0; fi\n'
                        'if [[ "${url}" == *".sha256" ]]; then\n'
                        '  sha256sum "${payload_file}" | awk \'{print $1}\' > "${out}"\n'
                        "  exit 0\n"
                        "fi\n"
                        'cp "${payload_file}" "${out}"\n'
                    )
            for name in ("install", "id", "dpkg", "apt-get", "systemctl", "su", "kubectl", "curl"):
                os.chmod(os.path.join(mock_bin, name), 0o755)

            content = (
                self.upgrade_text
                .replace("/etc/wsl-agent-sandbox/policy.json", self._posix_expr(policy_path))
                .replace("/usr/local/sbin/box-hardening.sh", self._posix_expr(hardening_stub))
                .replace("/usr/local/aws-cli", os.path.join(self._posix_expr(tmpdir), "missing-aws"))
                .replace("/usr/local/share/dotnet", os.path.join(self._posix_expr(tmpdir), "missing-dotnet"))
                .replace("/usr/local/bin/kubectl", self._posix_expr(kubectl_dest))
                .replace('"/home/${AGENT_NAME}/.cargo/bin/rustup"', f'"{self._posix_expr(tmpdir)}/missing-rustup"')
            )
            with open(upgrade_copy, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            os.chmod(upgrade_copy, 0o755)

            env = os.environ.copy()
            env["PATH"] = f"{self._posix_expr(mock_bin)}:{self._posix_expr(sys_bin)}"
            env["TMPDIR"] = self._posix_expr(work_tmp)
            if with_bash_env_proxy:
                env["BASH_ENV"] = posix_profile
                env["HTTP_PROXY"] = "http://127.0.0.1:3128"
                env["HTTPS_PROXY"] = "http://127.0.0.1:3128"
                env["http_proxy"] = "http://127.0.0.1:3128"
                env["https_proxy"] = "http://127.0.0.1:3128"

            proc = subprocess.run(
                ["bash", self._posix_expr(upgrade_copy), "toolchains"],
                env=env,
                capture_output=True,
                text=True,
            )
            leftovers = os.listdir(work_tmp)
            with open(hardening_log, encoding="utf-8") as f:
                hardening_calls = f.read().splitlines()
            with open(env_log, encoding="utf-8") as f:
                self._last_env_records = f.read().splitlines()
            return proc, leftovers, hardening_calls

    def test_upgrade_tools_mid_run_curl_failure_cleans_tmpdir_and_fires_outer_exit_trap(self):
        proc, leftovers, hardening_calls = self._run_upgrade_kubectl_harness(
            fail_download=True, with_bash_env_proxy=True
        )
        self.assertNotEqual(proc.returncode, 0, "Expected curl failure to abort upgrade-tools.sh")
        self.assertEqual(leftovers, [], f"Leaked temp entries in TMPDIR: {leftovers}")
        self.assertEqual(hardening_calls, ["open=1", "open=0"])
        self.assertTrue(self._last_env_records)
        for rec in self._last_env_records:
            self.assertEqual(rec, "curl|||||")

    def test_upgrade_tools_subshell_preserves_parent_version_deltas_and_cleans_tmpdir(self):
        proc, leftovers, hardening_calls = self._run_upgrade_kubectl_harness(
            fail_download=False, with_bash_env_proxy=True
        )
        self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
        self.assertEqual(leftovers, [], f"Leaked temp entries in TMPDIR: {leftovers}")
        self.assertEqual(hardening_calls, ["open=1", "open=0"])
        self.assertIn("kubectl: v1.30.0 -> v1.31.0", proc.stdout)
        self.assertTrue(self._last_env_records)
        for rec in self._last_env_records:
            self.assertEqual(rec, "curl|||||")

    def _write_exec(self, path: str, content: str):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.chmod(path, 0o755)

    def _write_mock_install(self, mock_bin: str):
        self._write_exec(
            os.path.join(mock_bin, "install"),
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'if [[ "${1:-}" == "-d" || "${2:-}" == "-d" || "${1:-}" == "-m" && " $* " == *" -d "* ]]; then\n'
            '  mkdir -p "${*: -1}"\n'
            "  exit 0\n"
            "fi\n"
            'src="${*: -2:1}"\n'
            'dst="${*: -1}"\n'
            'mkdir -p "$(dirname "${dst}")"\n'
            'cp "${src}" "${dst}"\n'
            'chmod 0755 "${dst}"\n',
        )

    @staticmethod
    def _build_uv_release_artifacts(tmpdir: str, bin_script: str, tamper_sha: bool = False):
        import hashlib
        import io
        import tarfile

        archive_name = "uv-x86_64-unknown-linux-gnu.tar.gz"
        archive_path = os.path.join(tmpdir, archive_name)
        sha_path = os.path.join(tmpdir, f"{archive_name}.sha256")

        with tarfile.open(archive_path, "w:gz") as tf:
            for name, payload in (("uv-x86_64-unknown-linux-gnu/uv", bin_script), ("uv-x86_64-unknown-linux-gnu/uvx", "#!/usr/bin/env bash\nexit 0\n")):
                data = payload.encode("utf-8")
                ti = tarfile.TarInfo(name=name)
                ti.size = len(data)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(data))

        with open(archive_path, "rb") as af:
            digest = hashlib.sha256(af.read()).hexdigest()
        if tamper_sha:
            digest = ("0" if digest[0] != "0" else "1") + digest[1:]
        with open(sha_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(f"{digest}  {archive_name}\n")
        return archive_path, sha_path

    def test_install_tools_end_to_end_clears_bash_env_and_proxy_in_children_and_su(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            posix_tmp = self._posix_expr(tmpdir)
            policy_path = os.path.join(tmpdir, "policy.json")
            profile_script = os.path.join(tmpdir, "99-agent-box.sh")
            env_log = os.path.join(tmpdir, "env.log")
            mock_bin = os.path.join(tmpdir, "mock-bin")
            sys_bin = os.path.join(tmpdir, "sys-bin")
            usr_local_bin = os.path.join(tmpdir, "usr-local-bin")
            install_copy = os.path.join(tmpdir, "install-tools.sh")
            for d in (mock_bin, sys_bin, usr_local_bin):
                os.makedirs(d, exist_ok=True)

            posix_profile = self._posix_expr(profile_script)
            posix_env_log = self._posix_expr(env_log)
            posix_usr_local_bin = self._posix_expr(usr_local_bin)

            uv_stub = (
                "#!/usr/bin/env bash\n"
                f'echo "uv_cli|${{BASH_ENV:-}}|${{HTTP_PROXY:-}}|${{HTTPS_PROXY:-}}|${{http_proxy:-}}|${{https_proxy:-}}" >> "{posix_env_log}"\n'
                "bash -c 'echo \"uv_nested_bash|${BASH_ENV:-}|${HTTP_PROXY:-}|${HTTPS_PROXY:-}|${http_proxy:-}|${https_proxy:-}\" >> \""
                + posix_env_log
                + "\"'\n"
            )
            archive_path, sha_path = self._build_uv_release_artifacts(tmpdir, uv_stub)

            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "agentUser": {"name": "agent", "uid": 26040, "gid": 26040},
                        "packages": {"installUv": True, "installAider": True},
                    },
                    f,
                )
            with open(profile_script, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    f'export BASH_ENV="{posix_profile}"\n'
                    'export HTTP_PROXY="http://127.0.0.1:3128"\n'
                    'export HTTPS_PROXY="http://127.0.0.1:3128"\n'
                    'export http_proxy="http://127.0.0.1:3128"\n'
                    'export https_proxy="http://127.0.0.1:3128"\n'
                )

            self._symlink_sys_bin(sys_bin)
            self._write_mock_install(mock_bin)

            for tool, body in (
                ("id", 'if [[ "${1:-}" == "-u" && $# -eq 1 ]]; then echo 0; else exit 1; fi'),
                ("dpkg", "echo amd64"),
                ("apt-get", "exit 0"),
                ("systemctl", "exit 0"),
                ("su", f'cmd="${{*: -1}}"\nsource "{posix_profile}"\nbash -c "${{cmd}}"'),
            ):
                self._write_exec(os.path.join(mock_bin, tool), f"#!/usr/bin/env bash\n{body}\n")

            release_json = json.dumps(
                {
                    "tag_name": "0.7.0",
                    "assets": [
                        {
                            "name": "uv-x86_64-unknown-linux-gnu.tar.gz",
                            "browser_download_url": "https://example.invalid/uv.tar.gz",
                        },
                        {
                            "name": "uv-x86_64-unknown-linux-gnu.tar.gz.sha256",
                            "browser_download_url": "https://example.invalid/uv.tar.gz.sha256",
                        },
                    ],
                }
            )
            release_json_path = os.path.join(tmpdir, "uv-release.json")
            with open(release_json_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(release_json)

            self._write_exec(
                os.path.join(mock_bin, "curl"),
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                f'echo "curl|${{BASH_ENV:-}}|${{HTTP_PROXY:-}}|${{HTTPS_PROXY:-}}|${{http_proxy:-}}|${{https_proxy:-}}" >> "{posix_env_log}"\n'
                'url="${*: -1}"\n'
                'out=""\n'
                'while [[ $# -gt 0 ]]; do\n'
                '  case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac\n'
                "done\n"
                'if [[ "${url}" == *"api.github.com"* ]]; then\n'
                f'  cat "{self._posix_expr(release_json_path)}"\n'
                "  exit 0\n"
                "fi\n"
                'if [[ "${url}" == *".sha256" ]]; then\n'
                f'  cp "{self._posix_expr(sha_path)}" "${{out}}"\n'
                "  exit 0\n"
                "fi\n"
                'if [[ "${url}" == *".tar.gz" ]]; then\n'
                f'  cp "{self._posix_expr(archive_path)}" "${{out}}"\n'
                "  exit 0\n"
                "fi\n"
                "exit 22\n",
            )

            content = (
                self.install_text
                .replace("/etc/wsl-agent-sandbox/policy.json", self._posix_expr(policy_path))
                .replace("/usr/local/bin", posix_usr_local_bin)
                .replace("/home/${AGENT_NAME}", f"{posix_tmp}/home/${{AGENT_NAME}}")
            )
            with open(install_copy, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            os.chmod(install_copy, 0o755)

            env = os.environ.copy()
            env["PATH"] = f"{self._posix_expr(mock_bin)}:{self._posix_expr(sys_bin)}:{posix_usr_local_bin}"
            env["BASH_ENV"] = posix_profile
            env["HTTP_PROXY"] = "http://127.0.0.1:3128"
            env["HTTPS_PROXY"] = "http://127.0.0.1:3128"
            env["http_proxy"] = "http://127.0.0.1:3128"
            env["https_proxy"] = "http://127.0.0.1:3128"

            proc = subprocess.run(
                ["bash", self._posix_expr(install_copy)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
            with open(env_log, encoding="utf-8") as f:
                records = f.read().splitlines()
            stages = {r.split("|", 1)[0]: r for r in records}
            self.assertEqual(
                set(stages.keys()),
                {"curl", "uv_cli", "uv_nested_bash"},
                records,
            )
            for stage, rec in stages.items():
                self.assertEqual(rec, f"{stage}|||||", f"Proxy/BASH_ENV leaked in {stage}: {rec}")

    def test_no_unverified_curl_pipe_shell_and_signed_nodesource_apt(self):
        for label, text in (("install-tools.sh", self.install_text), ("upgrade-tools.sh", self.upgrade_text)):
            self.assertNotRegex(
                text,
                r"curl\b[^|\n]*\|\s*(?:env\s+[^|\n]*\s+)?(?:ba)?sh\b",
                f"Unverified curl | shell pipe found in {label}",
            )
        self.assertIn("https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key", self.install_text)
        self.assertIn("signed-by=/etc/apt/keyrings/nodesource.gpg", self.install_text)
        self.assertNotIn("dotnet-install.sh.sha256", self.install_text)
        self.assertNotIn("dotnet-install.sh.sha256", self.upgrade_text)
        self.assertIn("no companion .sha256/.sig", self.install_text)
        self.assertIn("no companion .sha256/.sig", self.upgrade_text)

    def _run_aws_verify_case(self, script_text: str, fn_name: str, gpg_mode: str):
        fn_verify = _extract_bash_function(script_text, "verify_aws_cli_zip_sig")
        fn_target = _extract_bash_function(script_text, fn_name)
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_bin = os.path.join(tmpdir, "mock-bin")
            aws_dir = os.path.join(tmpdir, "aws-cli")
            sys_bin = os.path.join(tmpdir, "sys-bin")
            unzip_log = os.path.join(tmpdir, "unzip.log")
            aws_install_log = os.path.join(tmpdir, "aws-install.log")
            gpg_log = os.path.join(tmpdir, "gpg.log")
            for d in (mock_bin, aws_dir, sys_bin):
                os.makedirs(d, exist_ok=True)
            self._symlink_sys_bin(sys_bin)

            self._write_exec(os.path.join(mock_bin, "aws"), "#!/usr/bin/env bash\necho 'aws-cli/2.15.0'\n")
            if gpg_mode == "bad_fpr":
                gpg_body = (
                    'if [[ "$*" == *"--list-keys"* ]]; then echo "fpr:::::::::DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF:"; exit 0; fi\n'
                    "exit 0\n"
                )
            elif gpg_mode == "bad_sig":
                gpg_body = (
                    'if [[ "$*" == *"--list-keys"* ]]; then echo "fpr:::::::::FB5DB77FD5C118B80511ADA8A6310ACC4672475C:"; exit 0; fi\n'
                    'if [[ "$*" == *"--verify"* ]]; then exit 2; fi\n'
                    "exit 0\n"
                )
            else:
                gpg_body = (
                    'if [[ "$*" == *"--list-keys"* ]]; then echo "fpr:::::::::FB5DB77FD5C118B80511ADA8A6310ACC4672475C:"; exit 0; fi\n'
                    "exit 0\n"
                )
            self._write_exec(
                os.path.join(mock_bin, "gpg"),
                f'#!/usr/bin/env bash\necho "$*" >> "{self._posix_expr(gpg_log)}"\n{gpg_body}',
            )
            self._write_exec(
                os.path.join(mock_bin, "unzip"),
                "#!/usr/bin/env bash\n"
                f'echo "$*" >> "{self._posix_expr(unzip_log)}"\n'
                'dest="${*: -1}"\nmkdir -p "${dest}/aws"\n'
                f'printf "#!/usr/bin/env bash\necho \\$* >> \\"{self._posix_expr(aws_install_log)}\\"\n" > "${{dest}}/aws/install"\n'
                'chmod +x "${dest}/aws/install"\n',
            )
            self._write_exec(
                os.path.join(mock_bin, "curl"),
                "#!/usr/bin/env bash\n"
                'out=""\nwhile [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac; done\n'
                'touch "${out}"\n',
            )

            bash_code = "\n".join([
                "set -euo pipefail",
                "declare -A BEFORE_VERSIONS=()",
                "declare -A AFTER_VERSIONS=()",
                'log() { echo "[aws-test] $*"; }',
                'record_ver() { :; }',
                fn_verify,
                fn_target,
                'export PATH="$1:$2"',
                f'{fn_name} "$3" "$1" "amd64"',
            ])
            proc = subprocess.run(
                ["bash", "-c", bash_code, "_", self._posix_expr(mock_bin), self._posix_expr(sys_bin), self._posix_expr(aws_dir)],
                capture_output=True,
                text=True,
            )
            unzipped = os.path.exists(unzip_log)
            installed = os.path.exists(aws_install_log)
            return proc, unzipped, installed

    def test_aws_cli_pgp_verification_fails_closed_on_bad_sig_or_fingerprint(self):
        for script_text, fn_name in ((self.install_text, "install_aws_cli"), (self.upgrade_text, "upgrade_aws_cli")):
            proc, unzipped, installed = self._run_aws_verify_case(script_text, fn_name, "ok")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(unzipped and installed, f"{fn_name} should install when signature passes")

            for bad_mode in ("bad_sig", "bad_fpr"):
                proc_bad, unzipped_bad, installed_bad = self._run_aws_verify_case(script_text, fn_name, bad_mode)
                self.assertNotEqual(proc_bad.returncode, 0, f"{fn_name} ({bad_mode}) must fail closed")
                self.assertFalse(unzipped_bad, f"{fn_name} ({bad_mode}) must not unzip before verification")
                self.assertFalse(installed_bad, f"{fn_name} ({bad_mode}) must not run aws/install")

    def test_install_uv_verifies_sha256_and_aborts_on_mismatch(self):
        fn_gh = _extract_bash_function(self.install_text, "fetch_github_latest_json")
        fn_uv = _extract_bash_function(self.install_text, "install_uv")
        for tamper in (False, True):
            with tempfile.TemporaryDirectory() as tmpdir:
                mock_bin = os.path.join(tmpdir, "mock-bin")
                sys_bin = os.path.join(tmpdir, "sys-bin")
                dest_bin = os.path.join(tmpdir, "dest-bin")
                for d in (mock_bin, sys_bin, dest_bin):
                    os.makedirs(d, exist_ok=True)
                self._symlink_sys_bin(sys_bin)
                self._write_mock_install(mock_bin)
                archive_path, sha_path = self._build_uv_release_artifacts(
                    tmpdir, "#!/usr/bin/env bash\necho 'uv 0.7.0'\n", tamper_sha=tamper
                )
                release_json = json.dumps({
                    "tag_name": "0.7.0",
                    "assets": [
                        {"name": "uv-x86_64-unknown-linux-gnu.tar.gz", "browser_download_url": "https://example.invalid/uv.tar.gz"},
                        {"name": "uv-x86_64-unknown-linux-gnu.tar.gz.sha256", "browser_download_url": "https://example.invalid/uv.tar.gz.sha256"},
                    ],
                })
                rel_path = os.path.join(tmpdir, "rel.json")
                with open(rel_path, "w", encoding="utf-8") as f:
                    f.write(release_json)
                self._write_exec(
                    os.path.join(mock_bin, "curl"),
                    "#!/usr/bin/env bash\nset -euo pipefail\n"
                    'url="${*: -1}"\nout=""\nwhile [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac; done\n'
                    f'if [[ "${{url}}" == *"api.github.com"* ]]; then cat "{self._posix_expr(rel_path)}"; exit 0; fi\n'
                    f'if [[ "${{url}}" == *".sha256" ]]; then cp "{self._posix_expr(sha_path)}" "${{out}}"; exit 0; fi\n'
                    f'cp "{self._posix_expr(archive_path)}" "${{out}}"\n',
                )
                bash_code = "\n".join([
                    "set -euo pipefail",
                    'log() { echo "[uv-test] $*"; }',
                    fn_gh,
                    fn_uv,
                    'export PATH="$1:$2"',
                    'install_uv "$3" "amd64"',
                ])
                proc = subprocess.run(
                    ["bash", "-c", bash_code, "_", self._posix_expr(mock_bin), self._posix_expr(sys_bin), self._posix_expr(dest_bin)],
                    capture_output=True,
                    text=True,
                )
                if tamper:
                    self.assertNotEqual(proc.returncode, 0, "Tampered uv checksum must fail")
                    self.assertFalse(os.path.exists(os.path.join(dest_bin, "uv")))
                else:
                    self.assertEqual(proc.returncode, 0, f"{proc.stderr}\n{proc.stdout}")
                    self.assertTrue(os.path.exists(os.path.join(dest_bin, "uv")))
                    self.assertTrue(os.path.exists(os.path.join(dest_bin, "uvx")))

    def test_install_rust_verifies_sha256_and_aborts_on_mismatch(self):
        import hashlib

        fn_rust = _extract_bash_function(self.install_text, "install_rust_toolchain")
        for mode in ("ok", "bad_sha", "invalid_sha_format"):
            with tempfile.TemporaryDirectory() as tmpdir:
                mock_bin = os.path.join(tmpdir, "mock-bin")
                sys_bin = os.path.join(tmpdir, "sys-bin")
                ran_log = os.path.join(tmpdir, "rustup-ran.log")
                payload_path = os.path.join(tmpdir, "rustup-init.payload")
                sha_path = os.path.join(tmpdir, "rustup-init.sha256")
                for d in (mock_bin, sys_bin):
                    os.makedirs(d, exist_ok=True)
                self._symlink_sys_bin(sys_bin)
                self._write_exec(
                    payload_path,
                    f'#!/usr/bin/env bash\necho "$*" >> "{self._posix_expr(ran_log)}"\n',
                )
                with open(payload_path, "rb") as pf:
                    digest = hashlib.sha256(pf.read()).hexdigest()
                if mode == "bad_sha":
                    digest = ("0" if digest[0] != "0" else "1") + digest[1:]
                with open(sha_path, "w", encoding="utf-8", newline="\n") as f:
                    if mode == "invalid_sha_format":
                        f.write("<html>not a checksum</html>\n")
                    else:
                        f.write(f"{digest} *target/x86_64-unknown-linux-gnu/release/rustup-init\n")
                self._write_exec(
                    os.path.join(mock_bin, "su"),
                    '#!/usr/bin/env bash\ncmd="${*: -1}"\nbash -c "${cmd}"\n',
                )
                self._write_exec(
                    os.path.join(mock_bin, "curl"),
                    "#!/usr/bin/env bash\nset -euo pipefail\n"
                    'url="${*: -1}"\nout=""\nwhile [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac; done\n'
                    f'if [[ "${{url}}" == *".sha256" ]]; then cp "{self._posix_expr(sha_path)}" "${{out}}"; exit 0; fi\n'
                    f'cp "{self._posix_expr(payload_path)}" "${{out}}"\n',
                )
                bash_code = "\n".join([
                    "set -euo pipefail",
                    'log() { echo "[rust-test] $*"; }',
                    'run_as_agent_no_proxy() { su -s /bin/bash - "${AGENT_NAME}" -c "$1"; }',
                    fn_rust,
                    'export PATH="$1:$2"',
                    'install_rust_toolchain "amd64" "agent" "https://example.invalid/rustup/dist"',
                ])
                proc = subprocess.run(
                    ["bash", "-c", bash_code, "_", self._posix_expr(mock_bin), self._posix_expr(sys_bin)],
                    capture_output=True,
                    text=True,
                )
                if mode == "ok":
                    self.assertEqual(proc.returncode, 0, f"{proc.stderr}\n{proc.stdout}")
                    with open(ran_log, encoding="utf-8") as f:
                        ran_args = f.read()
                    self.assertIn("-y --no-modify-path --profile default -c clippy -c rustfmt", ran_args)
                else:
                    self.assertNotEqual(proc.returncode, 0, f"Mode {mode} must fail closed")
                    self.assertFalse(os.path.exists(ran_log), f"Mode {mode} must not execute rustup-init")


if __name__ == "__main__":
    unittest.main()
