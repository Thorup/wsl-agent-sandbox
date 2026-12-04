import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED_SCRIPT_PATH = os.path.join(REPO_ROOT, "scripts", "linux", "box-seed-secrets.sh")
HARDENING_SCRIPT_PATH = os.path.join(REPO_ROOT, "scripts", "linux", "box-hardening.sh")


def load_seed_secrets_namespace(policy_path, argv):
    """Extract and execute the embedded Python heredoc from box-seed-secrets.sh up to mode dispatch."""
    with open(SEED_SCRIPT_PATH, "r", encoding="utf-8") as f:
        sh_text = f.read()
    match = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF\b", sh_text, re.DOTALL)
    if not match:
        raise RuntimeError("Could not locate PYEOF heredoc in box-seed-secrets.sh")
    py_code = match.group(1)

    # Split right before `# Modes:` so we can configure temp paths before running modes,
    # or execute the whole script with mocked sys.argv / paths.
    marker = "# ------------------------------------------------------------------\n# Modes:"
    idx = py_code.index(marker)
    defs_code = py_code[:idx]

    ns = {"__name__": "__box_seed_secrets_test__"}
    with mock.patch("sys.argv", ["box-seed-secrets.sh", policy_path] + argv):
        exec(compile(defs_code, SEED_SCRIPT_PATH, "exec"), ns)
    return ns, py_code[idx:]


class TestTtlSweepAndPersistentTimers(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = self.tmp_dir.name
        self.agent_home = os.path.join(self.root, "home", "agent")
        self.state_dir = os.path.join(self.agent_home, ".config", "wsl-agent-sandbox")
        self.keys_dir = os.path.join(self.state_dir, "keys")
        self.env_d_dir = os.path.join(self.state_dir, "env.d")
        self.systemd_dir = os.path.join(self.root, "etc", "systemd", "system")
        self.wants_dir = os.path.join(self.systemd_dir, "timers.target.wants")
        self.etc_dir = os.path.join(self.root, "etc", "wsl-agent-sandbox")
        self.run_ssh_dir = os.path.join(self.root, "run", "box-root", "ssh-agent")

        for d in (self.agent_home, self.state_dir, self.keys_dir, self.env_d_dir, self.systemd_dir, self.wants_dir, self.etc_dir):
            os.makedirs(d, exist_ok=True)

        self.policy_path = os.path.join(self.etc_dir, "policy.json")
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump({"agentUser": {"name": "agent", "uid": 26040, "gid": 26040}}, f)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _configure_ns(self, ns):
        ns["AGENT_HOME"] = self.agent_home
        ns["STATE_DIR"] = self.state_dir
        ns["KEYS_DIR"] = self.keys_dir
        ns["ENV_D_DIR"] = self.env_d_dir
        ns["SECRETS_ENV_FILE"] = os.path.join(self.state_dir, "secrets.env")
        ns["STATE_FILE"] = os.path.join(self.etc_dir, "seeded-services.json")
        ns["LEGACY_AGENT_STATE_FILE"] = os.path.join(self.state_dir, "seeded-services.json")
        ns["PROXY_CFG_FILE"] = os.path.join(self.etc_dir, "credential-proxy.json")
        ns["PROXY_TLS_DIR"] = os.path.join(self.etc_dir, "tls")
        ns["GH_PROXY_WRAPPER_PATH"] = os.path.join(self.root, "usr", "local", "bin", "gh")
        ns["SYSTEM_CA_BUNDLE_PATH"] = os.path.join(self.root, "etc", "ssl", "certs", "ca-certificates.crt")
        ns["SYSTEMD_UNIT_DIR"] = self.systemd_dir
        ns["SSH_AGENT_DIR"] = self.run_ssh_dir
        ns["SSH_AGENT_UPSTREAM_SOCK"] = os.path.join(self.run_ssh_dir, "upstream.sock")
        ns["SSH_AGENT_STATE_FILE"] = os.path.join(self.run_ssh_dir, "root-keys.json")
        ns["SSH_AGENT_ALLOWLIST_FILE"] = os.path.join(self.etc_dir, "ssh-agent-allowlist.json")
        ns["SSH_AGENT_ENV_FILE"] = os.path.join(self.env_d_dir, "90-ssh-agent-proxy.env")

    def test_sweep_expired_clears_only_expired_services(self):
        ns, _ = load_seed_secrets_namespace(self.policy_path, ["--sweep-expired"])
        self._configure_ns(ns)

        # Seed mock files for 'upcloud' (expired) and 'env' (active)
        with open(os.path.join(self.env_d_dir, "upcloud.env"), "w", encoding="utf-8") as f:
            f.write('export UPCLOUD_TOKEN="ucat_expired"\n')
        with open(os.path.join(self.env_d_dir, "env.env"), "w", encoding="utf-8") as f:
            f.write('export ACTIVE_VAR="still_valid"\n')
        with mock.patch("os.chown", create=True), mock.patch("os.fchown", create=True):
            ns["rebuild_secrets_env"]()

        # Add credential-proxy route for expired service and active service
        with open(ns["PROXY_CFG_FILE"], "w", encoding="utf-8") as f:
            json.dump({"routes": {"upcloud": {"upstream": "https://api.upcloud.com"}, "env": {"upstream": "https://example.com"}}}, f)

        # Create persistent timer/service files for expired service
        for suffix in (".timer", ".service"):
            with open(os.path.join(self.systemd_dir, f"wsl-box-ttl-upcloud{suffix}"), "w", encoding="utf-8") as f:
                f.write("[Unit]\nDescription=test\n")
        with open(os.path.join(self.wants_dir, "wsl-box-ttl-upcloud.timer"), "w", encoding="utf-8") as f:
            f.write("[Unit]\n")

        state = {
            "updatedAt": "2020-01-01T00:00:00Z",
            "services": {
                "upcloud": {
                    "envVars": ["UPCLOUD_TOKEN"],
                    "updatedAt": "2020-01-01T00:00:00Z",
                    "expiresAt": "2020-01-01T00:00:00Z",
                },
                "env": {
                    "envVars": ["ACTIVE_VAR"],
                    "updatedAt": "2026-01-01T00:00:00Z",
                    "expiresAt": "2099-01-01T00:00:00Z",
                },
            },
        }
        with open(ns["STATE_FILE"], "w", encoding="utf-8") as f:
            json.dump(state, f)

        orig_isdir = os.path.isdir
        orig_isfile = os.path.isfile
        stdout = io.StringIO()
        with mock.patch("os.path.isdir", side_effect=lambda p: False if p == "/run/systemd/system" else orig_isdir(p)), \
             mock.patch("os.path.isfile", side_effect=lambda p: False if p == "/usr/local/sbin/box-sync-context.py" else orig_isfile(p)), \
             mock.patch("os.chown", create=True), \
             mock.patch("os.fchown", create=True), \
             contextlib.redirect_stdout(stdout):
            expired = ns["sweep_expired_services"]()

        self.assertEqual(expired, ["upcloud"])
        self.assertIn("[EXPIRED] Auto-cleared expired credentials for upcloud", stdout.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.env_d_dir, "upcloud.env")))
        self.assertTrue(os.path.exists(os.path.join(self.env_d_dir, "env.env")))

        # Persistent timer/service files for expired service must be removed
        self.assertFalse(os.path.exists(os.path.join(self.systemd_dir, "wsl-box-ttl-upcloud.timer")))
        self.assertFalse(os.path.exists(os.path.join(self.systemd_dir, "wsl-box-ttl-upcloud.service")))
        self.assertFalse(os.path.exists(os.path.join(self.wants_dir, "wsl-box-ttl-upcloud.timer")))

        # secrets.env must no longer contain UPCLOUD_TOKEN, but still contain ACTIVE_VAR
        with open(ns["SECRETS_ENV_FILE"], "r", encoding="utf-8") as f:
            secrets_env = f.read()
        self.assertNotIn("UPCLOUD_TOKEN", secrets_env)
        self.assertIn("ACTIVE_VAR", secrets_env)

        # credential-proxy.json must only have 'env' left
        with open(ns["PROXY_CFG_FILE"], "r", encoding="utf-8") as f:
            routes = json.load(f)["routes"]
        self.assertNotIn("upcloud", routes)
        self.assertIn("env", routes)

        # seeded-services.json must only have 'env' left
        with open(ns["STATE_FILE"], "r", encoding="utf-8") as f:
            new_state = json.load(f)
        self.assertNotIn("upcloud", new_state["services"])
        self.assertIn("env", new_state["services"])

    def test_status_proactively_sweeps_expired_services(self):
        ns, modes_code = load_seed_secrets_namespace(self.policy_path, ["--status"])
        self._configure_ns(ns)

        with open(os.path.join(self.env_d_dir, "upcloud.env"), "w", encoding="utf-8") as f:
            f.write('export UPCLOUD_TOKEN="ucat_expired"\n')
        with open(ns["STATE_FILE"], "w", encoding="utf-8") as f:
            json.dump({
                "updatedAt": "2020-01-01T00:00:00Z",
                "services": {
                    "upcloud": {
                        "envVars": ["UPCLOUD_TOKEN"],
                        "updatedAt": "2020-01-01T00:00:00Z",
                        "expiresAt": "2020-01-01T00:00:00Z",
                    }
                },
            }, f)

        orig_isdir = os.path.isdir
        orig_isfile = os.path.isfile
        stdout = io.StringIO()
        with mock.patch("os.path.isdir", side_effect=lambda p: False if p == "/run/systemd/system" else orig_isdir(p)), \
             mock.patch("os.path.isfile", side_effect=lambda p: False if p == "/usr/local/sbin/box-sync-context.py" else orig_isfile(p)), \
             mock.patch("os.chown", create=True), \
             mock.patch("os.fchown", create=True), \
             contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as cm:
                exec(compile(modes_code, SEED_SCRIPT_PATH, "exec"), ns)
        self.assertEqual(cm.exception.code, 0)
        out = stdout.getvalue()
        self.assertIn("[EXPIRED] Auto-cleared expired credentials for upcloud", out)
        self.assertIn("(none)", out)
        self.assertFalse(os.path.exists(ns["STATE_FILE"]))

    def test_persistent_ttl_units_rendered_and_cancelled(self):
        ns, _ = load_seed_secrets_namespace(self.policy_path, ["--status"])
        self._configure_ns(ns)

        with self.assertRaises(ValueError):
            ns["install_ttl_timer"]("../evil", 60)

        systemctl_calls = []

        def fake_run(cmd, **kwargs):
            systemctl_calls.append(cmd)
            res = mock.MagicMock()
            res.returncode = 0
            res.stdout = ""
            res.stderr = ""
            return res

        with mock.patch("os.path.isdir", side_effect=lambda p: True if p == "/run/systemd/system" else os.path.exists(p)), \
             mock.patch("subprocess.run", side_effect=fake_run):
            exp_dt = ns["install_ttl_timer"]("github", 3600)

        self.assertIsNotNone(exp_dt)
        svc_path = os.path.join(self.systemd_dir, "wsl-box-ttl-github.service")
        tmr_path = os.path.join(self.systemd_dir, "wsl-box-ttl-github.timer")
        self.assertTrue(os.path.isfile(svc_path))
        self.assertTrue(os.path.isfile(tmr_path))

        with open(svc_path, "r", encoding="utf-8") as f:
            svc_text = f.read()
        with open(tmr_path, "r", encoding="utf-8") as f:
            tmr_text = f.read()

        self.assertIn("Type=oneshot", svc_text)
        self.assertIn("Environment=WSL_BOX_TTL_ACTIVE_UNIT=wsl-box-ttl-github.service", svc_text)
        self.assertIn("ExecStart=/usr/local/sbin/box-seed-secrets.sh --clear --services github", svc_text)
        self.assertIn("Persistent=true", tmr_text)
        self.assertIn("AccuracySec=1s", tmr_text)
        self.assertRegex(tmr_text, r"OnCalendar=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC")
        self.assertIn("WantedBy=timers.target", tmr_text)
        self.assertEqual(
            systemctl_calls,
            [
                ["systemctl", "daemon-reload"],
                ["systemctl", "enable", "--now", "wsl-box-ttl-github.timer"],
            ],
        )

        # Simulate self-invocation from wsl-box-ttl-github.service:
        # Must NOT stop wsl-box-ttl-github.service, MUST still remove both unit files.
        systemctl_calls.clear()
        with open(os.path.join(self.wants_dir, "wsl-box-ttl-github.timer"), "w", encoding="utf-8") as f:
            f.write("[Unit]\n")
        with mock.patch.dict(os.environ, {"WSL_BOX_TTL_ACTIVE_UNIT": "wsl-box-ttl-github.service"}), \
             mock.patch("os.path.isdir", side_effect=lambda p: True if p == "/run/systemd/system" else os.path.exists(p)), \
             mock.patch("subprocess.run", side_effect=fake_run):
            ns["cancel_ttl_timer"]("github")

        self.assertFalse(os.path.exists(svc_path))
        self.assertFalse(os.path.exists(tmr_path))
        self.assertFalse(os.path.exists(os.path.join(self.wants_dir, "wsl-box-ttl-github.timer")))
        self.assertNotIn(["systemctl", "stop", "wsl-box-ttl-github.service"], systemctl_calls)
        self.assertIn(["systemctl", "disable", "--now", "wsl-box-ttl-github.timer"], systemctl_calls)
        self.assertIn(["systemctl", "daemon-reload"], systemctl_calls)

    def test_boot_ttl_sweep_decoupled_from_box_hardening(self):
        with open(HARDENING_SCRIPT_PATH, "r", encoding="utf-8") as f:
            hardening = f.read()
        self.assertNotIn("--sweep-expired", hardening)

        unit_path = os.path.join(REPO_ROOT, "systemd", "box-ttl-sweep.service")
        self.assertTrue(os.path.isfile(unit_path), "Missing systemd/box-ttl-sweep.service")
        with open(unit_path, "r", encoding="utf-8") as f:
            unit_text = f.read()
        self.assertIn("/usr/local/sbin/box-seed-secrets.sh --sweep-expired", unit_text)
        self.assertIn("After=box-hardening.service", unit_text)
        self.assertNotIn("Before=box-hardening.service", unit_text)
        self.assertNotIn("Before=systemd-user-sessions.service", unit_text)


@unittest.skipIf(os.name == "nt", "POSIX O_NOFOLLOW/dirfd semantics required")
class TestBoxSeedSecretsNofollowSecurity(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = self.tmp_dir.name
        self.agent_home = os.path.join(self.root, "home", "agent")
        self.state_dir = os.path.join(self.agent_home, ".config", "wsl-agent-sandbox")
        self.keys_dir = os.path.join(self.state_dir, "keys")
        self.env_d_dir = os.path.join(self.state_dir, "env.d")
        self.etc_dir = os.path.join(self.root, "etc", "wsl-agent-sandbox")
        for d in (self.agent_home, self.state_dir, self.keys_dir, self.env_d_dir, self.etc_dir):
            os.makedirs(d, exist_ok=True)
        self.policy_path = os.path.join(self.etc_dir, "policy.json")
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump({"agentUser": {"name": "agent", "uid": 26040, "gid": 26040}}, f)
        self.cred_proxy_path = os.path.join(self.etc_dir, "credential-proxy.json")
        self.secret_payload = '{"routes":{"claude":{"token":"SUPER_SECRET_TOKEN"}}}'
        with open(self.cred_proxy_path, "w", encoding="utf-8") as f:
            f.write(self.secret_payload)
        os.chmod(self.cred_proxy_path, 0o600)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _load_ns(self):
        ns, _ = load_seed_secrets_namespace(self.policy_path, ["--status"])
        ns["AGENT_HOME"] = self.agent_home
        ns["STATE_DIR"] = self.state_dir
        ns["KEYS_DIR"] = self.keys_dir
        ns["ENV_D_DIR"] = self.env_d_dir
        ns["SECRETS_ENV_FILE"] = os.path.join(self.state_dir, "secrets.env")
        ns["STATE_FILE"] = os.path.join(self.etc_dir, "seeded-services.json")
        ns["LEGACY_AGENT_STATE_FILE"] = os.path.join(self.state_dir, "seeded-services.json")
        ns["SSH_DIR"] = os.path.join(self.agent_home, ".ssh")
        ns["SSH_CONFIG_FILE"] = os.path.join(self.agent_home, ".ssh", "config")
        ns["GIT_USER_CONFIG_FILE"] = os.path.join(self.agent_home, ".gitconfig")
        return ns

    def test_symlinked_dir_and_file_to_root_secret_rejected_across_helpers(self):
        ns = self._load_ns()

        # 1. Symlinked directory inside AGENT_HOME -> root /etc/wsl-agent-sandbox
        sym_dir = os.path.join(self.agent_home, ".aws")
        os.symlink(self.etc_dir, sym_dir)
        with mock.patch("os.chown", create=True) as m_chown, mock.patch("os.fchown", create=True) as m_fchown:
            with self.assertRaises(ValueError):
                ns["ensure_agent_dir"](os.path.join(sym_dir, "nested"), mode=0o700)
            with self.assertRaises(ValueError):
                ns["write_agent_file"](os.path.join(sym_dir, "credential-proxy.json"), "PWNED", mode=0o600)
            with self.assertRaises(ValueError):
                ns["read_agent_file_nofollow"](os.path.join(sym_dir, "credential-proxy.json"))
            m_chown.assert_not_called()
            m_fchown.assert_not_called()

        with open(self.cred_proxy_path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), self.secret_payload)

        # 2. Symlinked files inside real AGENT_HOME directories -> /etc/wsl-agent-sandbox/credential-proxy.json
        os.makedirs(ns["SSH_DIR"], exist_ok=True)
        os.symlink(self.cred_proxy_path, ns["SSH_CONFIG_FILE"])
        os.symlink(self.cred_proxy_path, ns["GIT_USER_CONFIG_FILE"])
        os.symlink(self.cred_proxy_path, os.path.join(self.env_d_dir, "evil.env"))

        secret_ino = os.stat(self.cred_proxy_path).st_ino
        etc_ino = os.stat(self.etc_dir).st_ino
        fchown_inos = []

        def track_fchown(fd, uid, gid):
            fchown_inos.append(os.fstat(fd).st_ino)

        with mock.patch("os.chown", create=True) as m_chown, mock.patch("os.fchown", side_effect=track_fchown, create=True):
            with self.assertRaises(ValueError):
                ns["read_agent_file_nofollow"](ns["SSH_CONFIG_FILE"])
            with self.assertRaises(ValueError):
                ns["write_agent_file"](ns["SSH_CONFIG_FILE"], "OVERWRITTEN")
            with self.assertRaises(ValueError):
                ns["update_ssh_config"](ssh_hosts_block="Host foo")
            with self.assertRaises(ValueError):
                ns["update_gitconfig_include"](True)
            with self.assertRaises(ValueError):
                ns["rebuild_secrets_env"]()
            m_chown.assert_not_called()
            self.assertNotIn(secret_ino, fchown_inos)
            self.assertNotIn(etc_ino, fchown_inos)

        # Verify target secret file remained untouched and never leaked into secrets.env
        with open(self.cred_proxy_path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), self.secret_payload)
        self.assertFalse(os.path.exists(ns["SECRETS_ENV_FILE"]))

        # 3. Path traversal outside AGENT_HOME rejected
        with self.assertRaises(ValueError):
            ns["read_agent_file_nofollow"](os.path.join(self.agent_home, "..", "..", "etc", "wsl-agent-sandbox", "credential-proxy.json"))

    def test_default_state_file_is_root_only_and_ignores_agent_tampering(self):
        unconfigured_ns, _ = load_seed_secrets_namespace(self.policy_path, ["--status"])
        self.assertEqual(unconfigured_ns["STATE_FILE"], "/etc/wsl-agent-sandbox/seeded-services.json")

        ns = self._load_ns()
        ns["PROXY_CFG_FILE"] = os.path.join(self.etc_dir, "credential-proxy.json")
        ns["PROXY_TLS_DIR"] = os.path.join(self.etc_dir, "tls")
        ns["GH_PROXY_WRAPPER_PATH"] = os.path.join(self.tmp_dir.name, "usr", "local", "bin", "gh")
        ns["SYSTEMD_UNIT_DIR"] = os.path.join(self.etc_dir, "systemd")
        ns["SSH_AGENT_DIR"] = os.path.join(self.tmp_dir.name, "run-ssh")
        ns["SSH_AGENT_UPSTREAM_SOCK"] = os.path.join(ns["SSH_AGENT_DIR"], "upstream.sock")
        ns["SSH_AGENT_STATE_FILE"] = os.path.join(ns["SSH_AGENT_DIR"], "root-keys.json")
        ns["SSH_AGENT_ALLOWLIST_FILE"] = os.path.join(self.etc_dir, "ssh-agent-allowlist.json")
        ns["SSH_AGENT_ENV_FILE"] = os.path.join(self.env_d_dir, "90-ssh-agent-proxy.env")
        os.makedirs(ns["SYSTEMD_UNIT_DIR"], exist_ok=True)
        os.makedirs(ns["SSH_AGENT_DIR"], exist_ok=True)

        # Agent tampers with legacy ~/.config/wsl-agent-sandbox/seeded-services.json to forge
        # a distant expiresAt and inject an out-of-home keyPath
        forged_legacy = {
            "updatedAt": "2099-01-01T00:00:00Z",
            "services": {
                "upcloud": {"expiresAt": "2099-01-01T00:00:00Z"},
                "gcloud": {"keyPaths": [self.cred_proxy_path]},
            },
        }
        with open(ns["LEGACY_AGENT_STATE_FILE"], "w", encoding="utf-8") as f:
            json.dump(forged_legacy, f)

        # Before authoritative root state exists, load_state() ignores forged agent file
        self.assertEqual(ns["load_state"](), {"updatedAt": None, "services": {}})

        # Authoritative root state marks upcloud expired and env active
        with open(os.path.join(self.env_d_dir, "upcloud.env"), "w", encoding="utf-8") as f:
            f.write('export UPCLOUD_TOKEN="ucat_expired"\n')
        with open(os.path.join(self.env_d_dir, "env.env"), "w", encoding="utf-8") as f:
            f.write('export ACTIVE_VAR="still_valid"\n')

        auth_state = {
            "updatedAt": "2020-01-01T00:00:00Z",
            "services": {
                "upcloud": {
                    "updatedAt": "2020-01-01T00:00:00Z",
                    "expiresAt": "2020-01-01T01:00:00Z",
                },
                "env": {
                    "envVars": ["ACTIVE_VAR"],
                    "updatedAt": "2020-01-01T00:00:00Z",
                },
            },
        }
        with mock.patch("os.chown", create=True), mock.patch("os.fchown", create=True):
            ns["save_state"](auth_state)
            self.assertEqual(os.stat(ns["STATE_FILE"]).st_mode & 0o777, 0o600)
            self.assertFalse(os.path.lexists(ns["LEGACY_AGENT_STATE_FILE"]))

            # Recreate forged legacy file before TTL sweep to prove sweep ignores it and cleans it up
            with open(ns["LEGACY_AGENT_STATE_FILE"], "w", encoding="utf-8") as f:
                json.dump(forged_legacy, f)

            with mock.patch("subprocess.run"):
                ns["sweep_expired_services"]()

        self.assertFalse(os.path.exists(os.path.join(self.env_d_dir, "upcloud.env")))
        self.assertTrue(os.path.exists(os.path.join(self.env_d_dir, "env.env")))
        self.assertFalse(os.path.lexists(ns["LEGACY_AGENT_STATE_FILE"]))
        with open(self.cred_proxy_path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), self.secret_payload)

    def test_pinned_unlinks_reject_out_of_home_and_symlinks(self):
        ns = self._load_ns()
        outside_target = os.path.join(self.etc_dir, "protected-target")
        with open(outside_target, "w", encoding="utf-8") as f:
            f.write("DO_NOT_DELETE\n")

        with mock.patch("os.chown", create=True), mock.patch("os.fchown", create=True):
            # 1. Direct out-of-home and traversal targets rejected by remove_agent_file_quiet
            with self.assertRaises(ValueError):
                ns["remove_agent_file_quiet"](outside_target)
            with self.assertRaises(ValueError):
                ns["remove_agent_file_quiet"](os.path.join(self.agent_home, "..", "etc", "wsl-agent-sandbox", "protected-target"))

            # 2. Out-of-home gcloud.keyPaths, gcloud configs, and files.paths rejected
            gcloud_cfg = {
                "serviceAccountKeyJson": '{"type":"service_account","client_email":"sa@proj.iam.gserviceaccount.com"}',
                "project": "proj",
                "skipActivate": True,
                "setApplicationDefaultCredentials": False,
            }
            with self.assertRaises(ValueError):
                ns["seed_gcloud"](gcloud_cfg, {"keyPaths": [outside_target]})
            with self.assertRaises(ValueError):
                ns["clear_gcloud"]({"keyPaths": [outside_target]})
            with self.assertRaises(ValueError):
                ns["clear_gcloud"]({"profiles": ["../../../../etc/wsl-agent-sandbox/protected-target"]})
            with self.assertRaises(ValueError):
                ns["seed_files"]([], {"paths": [outside_target]})
            with self.assertRaises(ValueError):
                ns["clear_files"]({"paths": [outside_target]})

            # 3. Symlinked managed files inside AGENT_HOME also rejected (never followed)
            managed_sym = os.path.join(self.state_dir, "symlinked-file")
            os.symlink(outside_target, managed_sym)
            with self.assertRaises(ValueError):
                ns["remove_agent_file_quiet"](managed_sym)
            with self.assertRaises(ValueError):
                ns["clear_files"]({"paths": [managed_sym]})
            with self.assertRaises(ValueError):
                ns["clear_gcloud"]({"keyPaths": [managed_sym]})

        self.assertTrue(os.path.exists(outside_target))
        with open(outside_target, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "DO_NOT_DELETE\n")

    def test_ssh_agent_pid_tracking_verifies_comm_uid_and_rejects_pkill(self):
        ns = self._load_ns()
        for script_rel in ("box-seed-secrets.sh", "box-ssh-agent-ctl.sh"):
            with open(os.path.join(REPO_ROOT, "scripts", "linux", script_rel), "r", encoding="utf-8") as f:
                self.assertNotIn("pkill", f.read(), f"{script_rel} must not invoke pkill")

        proc_root = os.path.join(self.tmp_dir.name, "fake-proc")
        run_dir = os.path.join(self.tmp_dir.name, "run-ssh-pid")
        os.makedirs(run_dir, exist_ok=True)
        sock_path = os.path.join(run_dir, "upstream.sock")
        pid_file = os.path.join(run_dir, "upstream.pid")

        def write_fake_proc(pid, comm, uid, cmdline_args):
            pdir = os.path.join(proc_root, str(pid))
            os.makedirs(pdir, exist_ok=True)
            with open(os.path.join(pdir, "comm"), "w", encoding="utf-8") as f:
                f.write(f"{comm}\n")
            with open(os.path.join(pdir, "status"), "w", encoding="utf-8") as f:
                f.write(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
            with open(os.path.join(pdir, "cmdline"), "wb") as f:
                f.write(b"\x00".join(a.encode("utf-8") for a in cmdline_args) + b"\x00")

        # 1. Valid root ssh-agent for our socket is verified and signaled
        write_fake_proc(4242, "ssh-agent", 0, ["ssh-agent", "-s", "-a", sock_path])
        with open(pid_file, "w", encoding="utf-8") as f:
            f.write("4242\n")
        signals_sent = []

        def fake_kill(pid, sig):
            if sig == 0:
                raise ProcessLookupError()
            signals_sent.append((pid, sig))

        self.assertTrue(ns["verify_upstream_ssh_agent_pid"](4242, expected_sock=sock_path, proc_root=proc_root, expected_uid=0))
        ns["stop_upstream_ssh_agent"](pid_file=pid_file, sock_path=sock_path, proc_root=proc_root, expected_uid=0, kill_fn=fake_kill)
        self.assertEqual(len(signals_sent), 1)
        self.assertEqual(signals_sent[0][0], 4242)
        self.assertFalse(os.path.exists(pid_file))

        # 2. PID reused by non-ssh-agent (comm != ssh-agent) is NOT signaled
        write_fake_proc(5252, "python3", 0, ["python3", "-m", "http.server"])
        with open(pid_file, "w", encoding="utf-8") as f:
            f.write("5252\n")
        signals_sent.clear()
        self.assertFalse(ns["verify_upstream_ssh_agent_pid"](5252, expected_sock=sock_path, proc_root=proc_root, expected_uid=0))
        ns["stop_upstream_ssh_agent"](pid_file=pid_file, sock_path=sock_path, proc_root=proc_root, expected_uid=0, kill_fn=fake_kill)
        self.assertEqual(signals_sent, [])

        # 3. Non-root UID (uid != 0) or mismatched socket is NOT signaled
        write_fake_proc(6262, "ssh-agent", 1000, ["ssh-agent", "-s", "-a", sock_path])
        write_fake_proc(7272, "ssh-agent", 0, ["ssh-agent", "-s", "-a", "/tmp/other.sock"])
        self.assertFalse(ns["verify_upstream_ssh_agent_pid"](6262, expected_sock=sock_path, proc_root=proc_root, expected_uid=0))
        self.assertFalse(ns["verify_upstream_ssh_agent_pid"](7272, expected_sock=sock_path, proc_root=proc_root, expected_uid=0))
        with open(pid_file, "w", encoding="utf-8") as f:
            f.write("6262\n")
        ns["stop_upstream_ssh_agent"](pid_file=pid_file, sock_path=sock_path, proc_root=proc_root, expected_uid=0, kill_fn=fake_kill)
        self.assertEqual(signals_sent, [])

    def test_gh_git_credential_helper_cleaned_on_clear_and_proxy_or_disabled(self):
        ns = self._load_ns()
        gitconfig_sample = "\n".join([
            "[user]",
            "\tname = Sandbox Agent",
            "",
            '[credential "https://github.com"]',
            "\thelper = ",
            "\thelper = !/usr/bin/gh auth git-credential",
            "",
            '[credential "https://custom.example.com"]',
            "\thelper = cache",
            "",
            "# Managed by wsl-agent-sandbox (git) - START",
            "[include]",
            f"\tpath = {self.agent_home}/.ssh/wsl-agent-sandbox-git/gitconfig",
            "# Managed by wsl-agent-sandbox (git) - END",
            "",
        ])

        with mock.patch("os.chown", create=True), mock.patch("os.fchown", create=True):
            # 1. clear_github removes gh credential helper while keeping user/custom/managed blocks
            with open(ns["GIT_USER_CONFIG_FILE"], "w", encoding="utf-8") as f:
                f.write(gitconfig_sample)
            ns["clear_github"]({"hosts": ["github.com"]})
            with open(ns["GIT_USER_CONFIG_FILE"], "r", encoding="utf-8") as f:
                after_clear = f.read()
            self.assertNotIn("gh auth git-credential", after_clear)
            self.assertNotIn('credential "https://github.com"', after_clear)
            self.assertIn("[user]", after_clear)
            self.assertIn('credential "https://custom.example.com"', after_clear)
            self.assertIn("# Managed by wsl-agent-sandbox (git) - START", after_clear)

            # 2. seed_github with proxyBaseUrl (proxyInject: true) strips stale gh helper
            with open(ns["GIT_USER_CONFIG_FILE"], "w", encoding="utf-8") as f:
                f.write(gitconfig_sample)
            meta = ns["seed_github"](
                {
                    "token": "sandbox-proxy-github-placeholder",
                    "hostname": "github.com",
                    "proxyBaseUrl": "http://127.0.0.1:3129/github",
                    "setupGit": True,
                },
                {"hosts": ["github.com"]},
            )
            self.assertEqual(meta["hosts"], ["github.com"])
            with open(ns["GIT_USER_CONFIG_FILE"], "r", encoding="utf-8") as f:
                after_proxy = f.read()
            self.assertNotIn("gh auth git-credential", after_proxy)
            self.assertNotIn('credential "https://github.com"', after_proxy)
            self.assertIn('credential "https://custom.example.com"', after_proxy)

            # 3. seed_github with setupGit=False removes stale gh helper even without proxy
            with open(ns["GIT_USER_CONFIG_FILE"], "w", encoding="utf-8") as f:
                f.write(gitconfig_sample)
            ns["seed_github"](
                {
                    "token": "ghp_direct_pat_value",
                    "hostname": "github.com",
                    "setupGit": False,
                },
                {"hosts": ["github.com"]},
            )
            with open(ns["GIT_USER_CONFIG_FILE"], "r", encoding="utf-8") as f:
                after_disabled = f.read()
            self.assertNotIn("gh auth git-credential", after_disabled)
            self.assertNotIn('credential "https://github.com"', after_disabled)
            self.assertIn("[user]", after_disabled)

            # 4. Symlinked ~/.gitconfig must fail closed without touching target
            os.unlink(ns["GIT_USER_CONFIG_FILE"])
            os.symlink(self.cred_proxy_path, ns["GIT_USER_CONFIG_FILE"])
            with self.assertRaises(ValueError):
                ns["unset_gh_git_credential_helpers"](["github.com"])
        with open(self.cred_proxy_path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), self.secret_payload)

    def test_seed_ssh_uses_per_host_known_hosts_covers_host_parity(self):
        ns = self._load_ns()
        ns["SSH_MANAGED_DIR"] = os.path.join(ns["SSH_DIR"], "wsl-agent-sandbox")
        ns["SSH_KNOWN_HOSTS_FILE"] = os.path.join(ns["SSH_MANAGED_DIR"], "known_hosts")

        ssh_cfg = {
            "knownHosts": [
                "pinned.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinnedHostKey",
                "[port.example.com]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICustomPortKey",
            ],
            "hosts": [
                {"name": "pinned", "hostName": "pinned.example.com", "user": "alice"},
                {"name": "unpinned", "hostName": "unpinned.example.com", "user": "bob"},
                {"name": "custom-port", "hostName": "port.example.com", "port": 2222},
                {"name": "default-port", "hostName": "port.example.com", "port": 22},
                {"name": "override", "hostName": "unpinned.example.com", "strictHostKeyChecking": "no"},
            ],
        }
        with mock.patch("os.chown", create=True), mock.patch("os.fchown", create=True):
            ns["seed_ssh"](ssh_cfg, None)

        with open(ns["SSH_CONFIG_FILE"], "r", encoding="utf-8") as f:
            cfg_text = f.read()

        def extract_host_block(alias):
            m = re.search(rf"(?ms)^Host {re.escape(alias)}\n(.*?)(?=^Host |\n# ---|\Z)", cfg_text)
            self.assertIsNotNone(m, f"Missing Host block for {alias}")
            return m.group(1)

        self.assertIn("StrictHostKeyChecking yes", extract_host_block("pinned"))
        self.assertIn("StrictHostKeyChecking accept-new", extract_host_block("unpinned"))
        self.assertIn("StrictHostKeyChecking yes", extract_host_block("custom-port"))
        self.assertIn("StrictHostKeyChecking accept-new", extract_host_block("default-port"))
        self.assertIn("StrictHostKeyChecking no", extract_host_block("override"))

    def test_seed_github_proxy_gh_cli_lifecycle_and_wrapper_safety(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl CLI not available")

        ns = self._load_ns()
        ns["PROXY_CFG_FILE"] = os.path.join(self.etc_dir, "credential-proxy.json")
        ns["PROXY_TLS_DIR"] = os.path.join(self.etc_dir, "tls")
        ns["GH_PROXY_WRAPPER_PATH"] = os.path.join(self.tmp_dir.name, "usr", "local", "bin", "gh")
        ns["SYSTEM_CA_BUNDLE_PATH"] = os.path.join(self.tmp_dir.name, "etc", "ssl", "certs", "ca-certificates.crt")

        os.makedirs(os.path.dirname(ns["SYSTEM_CA_BUNDLE_PATH"]), exist_ok=True)
        with open(ns["SYSTEM_CA_BUNDLE_PATH"], "w", encoding="utf-8") as f:
            f.write("# mock-system-ca\n")

        orig_isdir = os.path.isdir
        with mock.patch("os.path.isdir", side_effect=lambda p: False if p == "/run/systemd/system" else orig_isdir(p)), \
             mock.patch("os.chown", create=True), \
             mock.patch("os.fchown", create=True):
            meta = ns["seed_github"](
                {
                    "token": "sandbox-proxy-github-placeholder123",
                    "hostname": "github.com",
                    "proxyBaseUrl": "http://127.0.0.1:3129/github",
                    "proxyGhCli": True,
                    "setupGit": False,
                    "exportEnv": True,
                },
                None,
            )
            self.assertTrue(meta["proxyGhCli"])
            self.assertIn("WSL_BOX_GH_PROXY_URL", meta["envVars"])

            routes = {
                "github": {
                    "upstreamBaseUrl": "https://api.github.com",
                    "expectedToken": "sandbox-proxy-github-placeholder123",
                    "injectHeaders": {"Authorization": "Bearer real-pat"},
                    "connectMitmHosts": ["api.github.com"],
                }
            }
            ns["sync_credential_proxy"](routes)

            # TLS cert/key/bundle created; NO ca.key left in PROXY_TLS_DIR
            tls_files = set(os.listdir(ns["PROXY_TLS_DIR"]))
            self.assertIn("gh-proxy-leaf.key", tls_files)
            self.assertIn("gh-proxy-leaf.crt", tls_files)
            self.assertIn("gh-proxy-ca-bundle.crt", tls_files)
            self.assertFalse(any("ca.key" in f for f in tls_files))
            with open(os.path.join(ns["PROXY_TLS_DIR"], "gh-proxy-ca-bundle.crt"), "r", encoding="utf-8") as f:
                bundle_txt = f.read()
            self.assertIn("# mock-system-ca", bundle_txt)
            self.assertIn("BEGIN CERTIFICATE", bundle_txt)

            # credential-proxy.json includes tlsMitm mapping api.github.com -> github
            with open(ns["PROXY_CFG_FILE"], "r", encoding="utf-8") as f:
                proxy_cfg = json.load(f)
            self.assertEqual(proxy_cfg["tlsMitm"]["hosts"], {"api.github.com": "github"})

            # Managed /usr/local/bin/gh wrapper installed
            self.assertTrue(os.path.isfile(ns["GH_PROXY_WRAPPER_PATH"]))
            with open(ns["GH_PROXY_WRAPPER_PATH"], "r", encoding="utf-8") as f:
                wrapper_txt = f.read()
            self.assertIn(ns["GH_PROXY_WRAPPER_MARKER"], wrapper_txt)
            self.assertIn("WSL_BOX_GH_PROXY_URL", wrapper_txt)
            self.assertIn("SSL_CERT_FILE", wrapper_txt)

            # Clearing github + empty routes cleans up wrapper and TLS artifacts
            ns["clear_github"](meta)
            ns["sync_credential_proxy"]({})
            self.assertFalse(os.path.exists(ns["GH_PROXY_WRAPPER_PATH"]))
            self.assertFalse(os.path.exists(os.path.join(ns["PROXY_TLS_DIR"], "gh-proxy-leaf.key")))
            self.assertFalse(os.path.exists(os.path.join(ns["PROXY_TLS_DIR"], "gh-proxy-ca-bundle.crt")))

            # Refuses to overwrite a non-managed /usr/local/bin/gh file
            os.makedirs(os.path.dirname(ns["GH_PROXY_WRAPPER_PATH"]), exist_ok=True)
            with open(ns["GH_PROXY_WRAPPER_PATH"], "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\necho custom-user-gh\n")
            with self.assertRaises(RuntimeError):
                ns["sync_gh_proxy_wrapper"](True)
            # And disabling wrapper leaves the non-managed user file untouched
            ns["sync_gh_proxy_wrapper"](False)
            self.assertTrue(os.path.isfile(ns["GH_PROXY_WRAPPER_PATH"]))


if __name__ == "__main__":
    unittest.main()
