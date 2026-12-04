import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT_PATH = os.path.join(REPO_ROOT, "scripts", "linux", "box-sync-context.py")

spec = importlib.util.spec_from_file_location("box_sync_context", SCRIPT_PATH)
box_sync_context = importlib.util.module_from_spec(spec)
spec.loader.exec_module(box_sync_context)


class TestBoxSyncContext(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = self.tmp_dir.name
        self.agent_home = os.path.join(self.root, "home", "agent")
        self.bin_dir = os.path.join(self.root, "bin")
        os.makedirs(self.agent_home, exist_ok=True)
        os.makedirs(self.bin_dir, exist_ok=True)

        uid = os.getuid() if hasattr(os, "getuid") else 26040
        gid = os.getgid() if hasattr(os, "getgid") else 26040
        self.policy_path = os.path.join(self.root, "policy.json")
        self.policy = {
            "distroName": "wsl-agent-sandbox",
            "agentUser": {"name": "agent", "uid": uid, "gid": gid},
            "sharedFolders": [
                {"name": "docs", "windowsPath": "C:\\docs", "mode": "ro", "allowDockerBind": True}
            ],
            "network": {
                "blockHostAndLan": True,
                "egressMode": "open",
                "allowedHostPorts": [{"port": 11434, "protocol": "tcp", "comment": "Ollama"}],
            },
            "docker": {"enabled": True, "allowBindPrefixes": ["/home/agent"]},
        }
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(self.policy, f)

        self.state_dir = os.path.join(self.agent_home, ".config", "wsl-agent-sandbox")
        self.keys_dir = os.path.join(self.state_dir, "keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        self.key_a = os.path.join(self.keys_dir, "gcloud-project-a.json")
        self.key_b = os.path.join(self.keys_dir, "gcloud-project-b.json")
        with open(self.key_a, "w", encoding="utf-8") as f:
            f.write('{"type":"service_account"}')
        with open(self.key_b, "w", encoding="utf-8") as f:
            f.write('{"type":"service_account"}')

        self.seeded_state = {
            "updatedAt": "2026-11-22T22:00:00Z",
            "services": {
                "gcloud": {
                    "defaultProject": "project-a",
                    "profiles": ["project-a", "project-b"],
                    "projectDetails": [
                        {
                            "name": "project-a",
                            "project": "my-gcp-project-a",
                            "clientEmail": "sa-a@my-gcp-project-a.iam.gserviceaccount.com",
                            "region": "europe-north1",
                            "zone": "",
                            "keyPath": self.key_a,
                            "setAdc": True,
                        },
                        {
                            "name": "project-b",
                            "project": "my-gcp-project-b",
                            "clientEmail": "sa-b@my-gcp-project-b.iam.gserviceaccount.com",
                            "region": "europe-west1",
                            "zone": "",
                            "keyPath": self.key_b,
                            "setAdc": True,
                        },
                    ],
                    "updatedAt": "2026-11-22T22:00:00Z",
                },
                "aws": {
                    "profiles": ["default", "staging"],
                    "defaultProfile": "default",
                    "updatedAt": "2026-11-22T22:00:00Z",
                },
                "git": {
                    "mode": "agent-proxy",
                    "hosts": ["github.com"],
                    "keys": ["github-git"],
                    "updatedAt": "2026-11-22T22:00:00Z",
                },
                "github": {
                    "hosts": ["github.com"],
                    "profiles": ["personal", "work-org"],
                    "defaultProfile": "personal",
                    "profileDetails": [
                        {
                            "name": "personal",
                            "owner": "Thorup",
                            "hostname": "github.com",
                            "user": "Thorup",
                            "gitProtocol": "ssh",
                            "proxyInject": True,
                        },
                        {
                            "name": "work-org",
                            "owner": "acme-org",
                            "hostname": "github.com",
                            "user": "Thorup",
                            "gitProtocol": "ssh",
                            "proxyInject": True,
                        },
                    ],
                    "updatedAt": "2026-11-22T22:00:00Z",
                },
            },
        }
        self.etc_state_dir = os.path.join(self.root, "etc", "wsl-agent-sandbox")
        os.makedirs(self.etc_state_dir, exist_ok=True)
        self.root_state_file = os.path.join(self.etc_state_dir, "seeded-services.json")
        with open(self.root_state_file, "w", encoding="utf-8") as f:
            json.dump(self.seeded_state, f)
        self._prev_state_env = os.environ.get("BOX_SECRETS_STATE_FILE")
        os.environ["BOX_SECRETS_STATE_FILE"] = self.root_state_file
        with open(os.path.join(self.state_dir, "github-profiles.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "defaultProfile": "personal",
                    "profiles": [
                        {
                            "name": "personal",
                            "owner": "Thorup",
                            "hostname": "github.com",
                            "token": "sandbox-proxy-github-personal-placeholder",
                            "user": "Thorup",
                            "gitProtocol": "ssh",
                            "exportEnv": True,
                            "proxyBaseUrl": "http://127.0.0.1:3129/github",
                        },
                        {
                            "name": "work-org",
                            "owner": "acme-org",
                            "hostname": "github.com",
                            "token": "sandbox-proxy-github-workorg-placeholder",
                            "user": "Thorup",
                            "gitProtocol": "ssh",
                            "exportEnv": True,
                            "proxyBaseUrl": "http://127.0.0.1:3129/github",
                        },
                    ],
                },
                f,
            )

    def tearDown(self):
        if self._prev_state_env is None:
            os.environ.pop("BOX_SECRETS_STATE_FILE", None)
        else:
            os.environ["BOX_SECRETS_STATE_FILE"] = self._prev_state_env
        self.tmp_dir.cleanup()

    def test_sync_generates_instructions_skills_and_preserves_custom_markdown(self):
        policy = dict(self.policy, agentContext={"instructionSyncMode": "summary"})
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(policy, f)

        gemini_md = os.path.join(self.agent_home, ".gemini", "GEMINI.md")
        os.makedirs(os.path.dirname(gemini_md), exist_ok=True)
        with open(gemini_md, "w", encoding="utf-8") as f:
            f.write("# My Custom Agent Notes\nAlways prefer concise code.\n")

        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

        with open(gemini_md, "r", encoding="utf-8") as f:
            merged_gemini = f.read()
        self.assertIn("# My Custom Agent Notes", merged_gemini)
        self.assertIn(box_sync_context.MARKER_BEGIN, merged_gemini)
        self.assertIn("`project-a` (project=`my-gcp-project-a`", merged_gemini)
        self.assertIn("`project-b` (project=`my-gcp-project-b`", merged_gemini)
        self.assertIn("use-gcloud <name>", merged_gemini)

        for rel_skill in (
            os.path.join(".gemini", "skills", "wsl-agent-sandbox", "SKILL.md"),
            os.path.join(".claude", "skills", "wsl-agent-sandbox", "SKILL.md"),
            os.path.join(".codex", "skills", "wsl-agent-sandbox", "SKILL.md"),
            os.path.join(".config", "opencode", "skills", "wsl-agent-sandbox", "SKILL.md"),
        ):
            skill_path = os.path.join(self.agent_home, rel_skill)
            self.assertTrue(os.path.isfile(skill_path), f"Missing {skill_path}")
            with open(skill_path, "r", encoding="utf-8") as f:
                skill_text = f.read()
            self.assertTrue(skill_text.startswith("---\nname: wsl-agent-sandbox\n"))
            frontmatter = skill_text.split("---\n", 2)[1]
            self.assertIn("use-github", frontmatter)
            self.assertIn("least-privilege", frontmatter)
            self.assertIn("box-context --explain", skill_text)
            self.assertIn("box-context --posture", skill_text)
            self.assertIn("Advisory & Security Protocol", skill_text)
            self.assertIn("Quick Error-to-Topic Triage", skill_text)
            self.assertIn("clear-secrets", skill_text)
            self.assertIn("box.local.json", skill_text)
            self.assertIn("use-gcloud <name-or-project-id>", skill_text)
            self.assertIn("use-aws <profile-name>", skill_text)

    def test_use_gcloud_and_use_aws_update_active_overrides(self):
        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)
        env = os.environ.copy()
        env["HOME"] = self.agent_home
        env["USERPROFILE"] = self.agent_home

        use_gcloud_bin = os.path.join(self.bin_dir, "use-gcloud")
        res = subprocess.run(
            [sys.executable, use_gcloud_bin, "project-b"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Activated 'project-b'", res.stdout)

        active_cfg = os.path.join(self.agent_home, ".config", "gcloud", "active_config")
        with open(active_cfg, "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "project-b")

        overrides_file = os.path.join(self.state_dir, "active-overrides.env")
        with open(overrides_file, "r", encoding="utf-8") as f:
            overrides_text = f.read()
        self.assertIn("CLOUDSDK_ACTIVE_CONFIG_NAME=", overrides_text)
        self.assertIn("project-b", overrides_text)
        self.assertIn("my-gcp-project-b", overrides_text)

        use_aws_bin = os.path.join(self.bin_dir, "use-aws")
        res_aws = subprocess.run(
            [sys.executable, use_aws_bin, "staging"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Activated AWS profile 'staging'", res_aws.stdout)
        with open(overrides_file, "r", encoding="utf-8") as f:
            overrides_both = f.read()
        self.assertIn("# >>> gcloud >>>", overrides_both)
        self.assertIn("# >>> aws >>>", overrides_both)
        self.assertIn("AWS_PROFILE=", overrides_both)

        # Verify use-aws --list reads active-overrides.env even when AWS_PROFILE is unset in os.environ
        env_no_aws = {k: v for k, v in env.items() if k != "AWS_PROFILE"}
        res_aws_list = subprocess.run(
            [sys.executable, use_aws_bin, "--list"],
            env=env_no_aws,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("* staging", res_aws_list.stdout)

        use_gh_bin = os.path.join(self.bin_dir, "use-github")
        res_gh = subprocess.run(
            [sys.executable, use_gh_bin, "acme-org"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Activated GitHub profile 'work-org'", res_gh.stdout)
        with open(overrides_file, "r", encoding="utf-8") as f:
            overrides_all = f.read()
        self.assertIn("# >>> github >>>", overrides_all)
        self.assertIn("WSL_BOX_GITHUB_PROFILE=", overrides_all)
        self.assertIn("sandbox-proxy-github-workorg-placeholder", overrides_all)
        self.assertIn("GITHUB_API_URL=", overrides_all)
        self.assertIn("GITHUB_TOKEN=", overrides_all)
        self.assertIn("unset GH_TOKEN GH_ENTERPRISE_TOKEN", overrides_all)

    def test_use_github_unsets_stale_vars_across_profiles(self):
        gh_profiles_path = os.path.join(self.state_dir, "github-profiles.json")
        with open(gh_profiles_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "defaultProfile": "personal",
                    "profiles": [
                        {
                            "name": "personal",
                            "owner": "Thorup",
                            "hostname": "github.com",
                            "token": "ghp_personal_real",
                            "user": "Thorup",
                            "gitProtocol": "https",
                            "exportEnv": True,
                            "proxyBaseUrl": "",
                        },
                        {
                            "name": "ghes",
                            "owner": "acme",
                            "hostname": "ghes.example.internal",
                            "token": "ghp_ghes_real",
                            "user": "Thorup",
                            "gitProtocol": "https",
                            "exportEnv": True,
                            "proxyBaseUrl": "",
                        },
                        {
                            "name": "noenv",
                            "owner": "noenv",
                            "hostname": "github.com",
                            "token": "ghp_noenv_real",
                            "user": "Thorup",
                            "gitProtocol": "https",
                            "exportEnv": False,
                            "proxyBaseUrl": "",
                        },
                        {
                            "name": "proxied",
                            "owner": "proxied",
                            "hostname": "github.com",
                            "token": "sandbox-proxy-github-abc",
                            "user": "Thorup",
                            "gitProtocol": "ssh",
                            "exportEnv": True,
                            "proxyBaseUrl": "http://127.0.0.1:3129/github",
                        },
                    ],
                },
                f,
            )

        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)
        env = dict(os.environ)
        env["HOME"] = self.agent_home
        use_gh_bin = os.path.join(self.bin_dir, "use-github")
        overrides_file = os.path.join(self.state_dir, "active-overrides.env")
        hosts_file = os.path.join(self.agent_home, ".config", "gh", "hosts.yml")

        # 1. Switch to github.com direct profile -> exports GH_TOKEN, unsets GH_ENTERPRISE_TOKEN & proxy vars
        subprocess.run([sys.executable, use_gh_bin, "personal"], env=env, check=True, capture_output=True)
        with open(overrides_file, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("export GH_TOKEN=ghp_personal_real", txt)
        self.assertIn("unset GH_ENTERPRISE_TOKEN GITHUB_API_URL GITHUB_TOKEN", txt)
        self.assertTrue(os.path.isfile(hosts_file))

        # 2. Switch to GHES direct profile -> exports GH_ENTERPRISE_TOKEN, unsets GH_TOKEN & proxy vars
        subprocess.run([sys.executable, use_gh_bin, "ghes"], env=env, check=True, capture_output=True)
        with open(overrides_file, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("export GH_ENTERPRISE_TOKEN=ghp_ghes_real", txt)
        self.assertIn("unset GH_TOKEN GITHUB_API_URL GITHUB_TOKEN", txt)

        # 3. Switch to exportEnv=False -> unsets all token & proxy vars
        subprocess.run([sys.executable, use_gh_bin, "noenv"], env=env, check=True, capture_output=True)
        with open(overrides_file, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("unset GH_TOKEN GH_ENTERPRISE_TOKEN GITHUB_API_URL GITHUB_TOKEN", txt)

        # 4. Switch to proxyInject=True -> exports GITHUB_API_URL + GITHUB_TOKEN, unsets GH_TOKEN/GH_ENTERPRISE_TOKEN, removes github.com from hosts.yml
        subprocess.run([sys.executable, use_gh_bin, "proxied"], env=env, check=True, capture_output=True)
        with open(overrides_file, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("export GITHUB_API_URL=http://127.0.0.1:3129/github", txt)
        self.assertIn("export GITHUB_TOKEN=sandbox-proxy-github-abc", txt)
        self.assertIn("unset GH_TOKEN GH_ENTERPRISE_TOKEN", txt)
        with open(hosts_file, "r", encoding="utf-8") as f:
            hosts_txt = f.read()
        self.assertNotIn("github.com:", hosts_txt)
        self.assertIn("ghes.example.internal:", hosts_txt)

        # 5. Switch to proxyGhCli=True (github.com + GHES) -> exports WSL_BOX_GH_PROXY_URL and unsets cleanly on switch back
        with open(gh_profiles_path, "r", encoding="utf-8") as f:
            gh_data = json.load(f)
        gh_data["profiles"].extend([
            {
                "name": "proxied-cli",
                "owner": "proxy-cli-owner",
                "hostname": "github.com",
                "token": "sandbox-proxy-github-cli-111",
                "gitProtocol": "ssh",
                "exportEnv": True,
                "proxyBaseUrl": "http://127.0.0.1:3129/github",
                "proxyGhCli": True,
            },
            {
                "name": "proxied-ghe-cli",
                "owner": "ghe-cli-owner",
                "hostname": "ghes.example.internal",
                "token": "sandbox-proxy-github-ghe-222",
                "gitProtocol": "ssh",
                "exportEnv": True,
                "proxyBaseUrl": "http://127.0.0.1:3129/github",
                "proxyGhCli": True,
            },
        ])
        with open(gh_profiles_path, "w", encoding="utf-8") as f:
            json.dump(gh_data, f)

        subprocess.run([sys.executable, use_gh_bin, "proxied-cli"], env=env, check=True, capture_output=True)
        with open(overrides_file, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("export GITHUB_API_URL=http://127.0.0.1:3129/github", txt)
        self.assertIn("export GITHUB_TOKEN=sandbox-proxy-github-cli-111", txt)
        self.assertIn("export WSL_BOX_GH_PROXY_URL=http://127.0.0.1:3129", txt)
        self.assertIn("unset GH_TOKEN GH_ENTERPRISE_TOKEN GH_HOST", txt)

        subprocess.run([sys.executable, use_gh_bin, "proxied-ghe-cli"], env=env, check=True, capture_output=True)
        with open(overrides_file, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("export WSL_BOX_GH_PROXY_URL=http://127.0.0.1:3129", txt)
        self.assertIn("export GH_HOST=ghes.example.internal", txt)
        self.assertIn("export GH_ENTERPRISE_TOKEN=sandbox-proxy-github-ghe-222", txt)

        # Switching back to REST-only proxied profile unsets WSL_BOX_GH_PROXY_URL and GH_HOST
        subprocess.run([sys.executable, use_gh_bin, "proxied"], env=env, check=True, capture_output=True)
        with open(overrides_file, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("unset GH_TOKEN GH_ENTERPRISE_TOKEN WSL_BOX_GH_PROXY_URL GH_HOST", txt)

    def test_empty_allow_bind_prefixes_preserved_and_rendered_as_denied(self):
        policy_empty = {
            "distroName": "wsl-agent-sandbox",
            "agentUser": {"name": "agent", "uid": 26040, "gid": 26040},
            "sharedFolders": [],
            "network": {"blockHostAndLan": True, "egressMode": "open", "allowedHostPorts": []},
            "docker": {"enabled": True, "allowBindPrefixes": []},
        }
        summary = box_sync_context.build_context_summary(policy_empty, {})
        self.assertEqual(summary["docker"]["allowBindPrefixes"], [])
        md = box_sync_context.render_context_markdown(summary)
        self.assertIn("denied by policy", md)
        self.assertNotIn("only allowed inside", md)
        self.assertNotIn("inside **.**", md)

        # Explicit [] still allows sharedFolders with allowDockerBind=True without adding /home/<agent>.
        policy_shared_only = dict(policy_empty)
        policy_shared_only["sharedFolders"] = [
            {"name": "docs", "windowsPath": "C:\\docs", "mode": "ro", "allowDockerBind": True}
        ]
        summary_shared = box_sync_context.build_context_summary(policy_shared_only, {})
        self.assertEqual(summary_shared["docker"]["allowBindPrefixes"], ["/shared/docs"])
        md_shared = box_sync_context.render_context_markdown(summary_shared)
        self.assertIn("only allowed inside `/shared/docs`", md_shared)
        self.assertNotIn("/home/agent`", md_shared)

        # Omitted allowBindPrefixes continues to default to /home/<agent>.
        policy_omitted = dict(policy_empty)
        policy_omitted["docker"] = {"enabled": True}
        summary_omitted = box_sync_context.build_context_summary(policy_omitted, {})
        self.assertEqual(summary_omitted["docker"]["allowBindPrefixes"], ["/home/agent"])
        md_omitted = box_sync_context.render_context_markdown(summary_omitted)
        self.assertIn("only allowed inside `/home/agent`", md_omitted)

    def test_custom_agent_home_and_network_egress_rendered(self):
        # 1. Custom agentUser.name with empty sharedFolders interpolates /home/dev and renders allowlist with blockHostAndLan=False.
        policy_custom = {
            "distroName": "wsl-agent-sandbox",
            "agentUser": {"name": "dev", "uid": 26100, "gid": 26100},
            "sharedFolders": [],
            "network": {
                "blockHostAndLan": False,
                "egressMode": "allowlist",
                "allowedDomains": ["llm-apis", "api.github.com"],
                "allowedHostPorts": [],
            },
            "docker": {"enabled": True},
        }
        summary = box_sync_context.build_context_summary(policy_custom, {})
        self.assertEqual(summary["agentUser"]["home"], "/home/dev")
        self.assertEqual(summary["network"]["allowedDomains"], ["llm-apis", "api.github.com"])

        md = box_sync_context.render_context_markdown(summary)
        self.assertIn("(none — work inside /home/dev)", md)
        self.assertNotIn("/home/agent", md)
        self.assertIn("blockHostAndLan=false", md)
        self.assertIn("egressMode=allowlist", md)
        self.assertIn("`llm-apis`, `api.github.com`", md)

        # 2. blockHostAndLan=True with egressMode="allowlist" and empty allowedDomains also renders Network + allowlist guidance.
        policy_strict = {
            "distroName": "wsl-agent-sandbox",
            "agentUser": {"name": "dev", "uid": 26100, "gid": 26100},
            "sharedFolders": [],
            "network": {
                "blockHostAndLan": True,
                "egressMode": "allowlist",
                "allowedDomains": [],
                "allowedHostPorts": [],
            },
            "docker": {"enabled": False},
        }
        summary_strict = box_sync_context.build_context_summary(policy_strict, {})
        self.assertEqual(summary_strict["network"]["allowedDomains"], [])
        md_strict = box_sync_context.render_context_markdown(summary_strict)
        self.assertIn("Direct traffic to Windows host & RFC1918 LAN is blocked", md_strict)
        self.assertIn("egressMode=allowlist", md_strict)
        self.assertIn("`(none)`", md_strict)

    @unittest.skipIf(os.name == "nt", "POSIX O_NOFOLLOW/dirfd semantics required")
    def test_rejects_symlinked_dir_and_md_target_outside_agent_home(self):
        from unittest import mock

        policy = dict(self.policy, agentContext={"instructionSyncMode": "summary"})
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(policy, f)

        outside_dir = os.path.join(self.root, "outside-etc")
        os.makedirs(outside_dir, exist_ok=True)
        outside_md = os.path.join(outside_dir, "GEMINI.md")
        outside_secret = os.path.join(outside_dir, "shadow-secret")
        with open(outside_md, "w", encoding="utf-8") as f:
            f.write("OUTSIDE_SECRET_DO_NOT_TOUCH\n")
        with open(outside_secret, "w", encoding="utf-8") as f:
            f.write("TOP_SECRET_DATA\n")

        # 1. Symlinked ~/.gemini directory pointing outside agent_home must fail closed
        sym_gemini = os.path.join(self.agent_home, ".gemini")
        os.symlink(outside_dir, sym_gemini)
        outside_dir_ino = os.stat(outside_dir).st_ino
        outside_md_ino = os.stat(outside_md).st_ino
        dir_fchown_inos = []
        with mock.patch("os.chown", create=True) as m_chown, mock.patch(
            "os.fchown", side_effect=lambda fd, u, g: dir_fchown_inos.append(os.fstat(fd).st_ino), create=True
        ):
            with self.assertRaises(ValueError):
                box_sync_context.read_owned_file_nofollow(
                    os.path.join(sym_gemini, "GEMINI.md"), root_Limit=self.agent_home
                )
            with self.assertRaises(ValueError):
                box_sync_context.write_owned_file(
                    os.path.join(sym_gemini, "GEMINI.md"),
                    "PWNED",
                    self.policy["agentUser"]["uid"],
                    self.policy["agentUser"]["gid"],
                    root_Limit=self.agent_home,
                )
            self.assertEqual(dir_fchown_inos, [])
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)
            self.assertIn("warning: skipping", stderr_buf.getvalue())
            m_chown.assert_not_called()
            self.assertNotIn(outside_dir_ino, dir_fchown_inos)
            self.assertNotIn(outside_md_ino, dir_fchown_inos)
        with open(outside_md, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "OUTSIDE_SECRET_DO_NOT_TOUCH\n")

        # 2. Real ~/.gemini dir with symlinked GEMINI.md -> outside secret file skips safely
        os.unlink(sym_gemini)
        os.makedirs(sym_gemini, exist_ok=True)
        sym_md = os.path.join(sym_gemini, "GEMINI.md")
        os.symlink(outside_secret, sym_md)
        secret_ino = os.stat(outside_secret).st_ino
        fchown_inos = []

        with mock.patch("os.chown", create=True) as m_chown, mock.patch(
            "os.fchown", side_effect=lambda fd, u, g: fchown_inos.append(os.fstat(fd).st_ino), create=True
        ):
            with self.assertRaises(ValueError):
                box_sync_context.read_owned_file_nofollow(sym_md, root_Limit=self.agent_home)
            with self.assertRaises(ValueError):
                box_sync_context.write_owned_file(
                    sym_md,
                    "OVERWRITTEN",
                    self.policy["agentUser"]["uid"],
                    self.policy["agentUser"]["gid"],
                    root_Limit=self.agent_home,
                )
            stderr_buf2 = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf2):
                box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)
            self.assertIn("warning: skipping", stderr_buf2.getvalue())
            m_chown.assert_not_called()
            self.assertNotIn(secret_ino, fchown_inos)

        with open(outside_secret, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "TOP_SECRET_DATA\n")

        # 3. Symlinked or tampered legacy agent seeded-services.json is ignored;
        # symlinked authoritative root state file must fail closed
        os.unlink(sym_md)
        legacy_state_file = os.path.join(self.state_dir, "seeded-services.json")
        os.symlink(outside_secret, legacy_state_file)
        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

        os.unlink(self.root_state_file)
        os.symlink(outside_secret, self.root_state_file)
        with self.assertRaises(ValueError):
            box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

    def test_ignores_legacy_agent_state_and_use_helpers_read_context_summary(self):
        legacy_state_file = os.path.join(self.state_dir, "seeded-services.json")
        with open(legacy_state_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "updatedAt": "2099-01-01T00:00:00Z",
                    "services": {
                        "gcloud": {
                            "defaultProject": "evil-project",
                            "projects": [{"name": "evil", "project": "evil-project", "configuration": "default"}],
                        },
                        "aws": {"defaultProfile": "evil-aws", "profiles": ["evil-aws"]},
                    },
                },
                f,
            )

        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

        summary_path = os.path.join(self.state_dir, "context-summary.json")
        with open(summary_path, "r", encoding="utf-8") as f:
            summary = json.load(f)
        self.assertEqual(summary["seededServices"]["gcloud"]["defaultProject"], "project-a")
        self.assertNotIn("evil", [p["name"] for p in summary["seededServices"]["gcloud"]["projects"]])

        # Even if root-only seeded-services.json is inaccessible to agent, use-* helpers still work via context-summary.json
        os.unlink(self.root_state_file)
        env = os.environ.copy()
        env["HOME"] = self.agent_home
        env["USERPROFILE"] = self.agent_home

        res_gc = subprocess.run(
            [sys.executable, os.path.join(self.bin_dir, "use-gcloud"), "project-b"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Activated 'project-b'", res_gc.stdout)

        res_aws = subprocess.run(
            [sys.executable, os.path.join(self.bin_dir, "use-aws"), "staging"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Activated AWS profile 'staging'", res_aws.stdout)

    def test_expanded_telemetry_surfaces_limits_tools_and_secret_lifecycle_without_secrets(self):
        rich_policy = {
            "distroName": "wsl-agent-sandbox",
            "agentUser": self.policy["agentUser"],
            "sharedFolders": [],
            "network": {
                "blockHostAndLan": True,
                "egressMode": "allowlist",
                "allowedDomains": ["api.github.com"],
                "blockedCidrs": ["10.0.0.0/8"],
                "logDrops": True,
            },
            "docker": {
                "enabled": True,
                "allowBindPrefixes": ["/home/agent"],
                "allowBuildKit": False,
                "allowedRegistries": ["docker.io", "ghcr.io"],
                "allowCapAdd": ["NET_BIND_SERVICE"],
                "denyEndpoints": ["/plugins", "/swarm"],
                "defaultLimits": {"memoryBytes": 536870912, "pidsLimit": 128},
                "maxLimits": {"memoryBytes": 1073741824, "nanoCpus": 2000000000},
            },
            "resources": {"memoryMax": "8G", "cpuQuota": "200%", "tasksMax": 512},
            "packages": {
                "apt": ["git", "jq"],
                "installDockerCli": True,
                "installRust": False,
                "installUv": True,
            },
        }
        rich_state = {
            "services": {
                "claude": {
                    "updatedAt": "2026-12-02T20:00:00Z",
                    "expiresAt": "2026-12-03T00:00:00Z",
                    "envVars": ["ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY"],
                },
                "jira": {
                    "updatedAt": "2026-12-02T20:00:00Z",
                    "server": "http://127.0.0.1:3129/jira",
                    "projectKey": "SAN",
                },
                "env": {
                    "updatedAt": "2026-12-02T20:00:00Z",
                    "envVars": ["MY_SECRET"],
                },
            }
        }
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(rich_policy, f)
        with open(self.root_state_file, "w", encoding="utf-8") as f:
            json.dump(rich_state, f)

        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

        env = dict(os.environ, HOME=self.agent_home)
        box_ctx_bin = os.path.join(self.bin_dir, "box-context")
        json_out = subprocess.run([sys.executable, box_ctx_bin, "--json"], env=env, capture_output=True, text=True, check=True).stdout
        summary = json.loads(json_out)

        self.assertEqual(summary["network"]["blockedCidrs"], ["10.0.0.0/8"])
        self.assertTrue(summary["network"]["logDrops"])
        self.assertFalse(summary["docker"]["allowBuildKit"])
        self.assertEqual(summary["docker"]["allowedRegistries"], ["docker.io", "ghcr.io"])
        self.assertEqual(summary["docker"]["allowCapAdd"], ["NET_BIND_SERVICE"])
        self.assertEqual(summary["docker"]["denyEndpoints"], ["/plugins", "/swarm"])
        self.assertEqual(summary["docker"]["maxLimits"], {"memoryBytes": 1073741824, "nanoCpus": 2000000000})
        self.assertTrue(summary["docker"]["tenantIsolation"])
        self.assertEqual(summary["resources"], {"memoryMax": "8G", "cpuQuota": "200%", "tasksMax": 512})
        self.assertEqual(summary["packages"]["enabledTools"], ["installDockerCli", "installUv"])
        self.assertEqual(summary["packages"]["disabledTools"], ["installRust"])
        self.assertEqual(summary["packages"]["apt"], ["git", "jq"])
        self.assertTrue(summary["seededServices"]["claude"]["hasTtl"])
        self.assertTrue(summary["seededServices"]["claude"]["proxyInject"])
        self.assertTrue(summary["seededServices"]["jira"]["proxyInject"])
        self.assertFalse(summary["seededServices"]["env"]["hasTtl"])

        md_out = subprocess.run([sys.executable, box_ctx_bin], env=env, capture_output=True, text=True, check=True).stdout
        self.assertIn("memoryMax=`8G`", md_out)
        self.assertIn("`installDockerCli`", md_out)
        self.assertIn("`proxyInject`, TTL until `2026-12-03T00:00:00Z`", md_out)
        self.assertIn("`env`**: Seeded and active (no TTL)", md_out)

    def test_box_context_explain_topics_and_risk_guidance(self):
        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)
        env = dict(os.environ, HOME=self.agent_home)
        box_ctx_bin = os.path.join(self.bin_dir, "box-context")

        list_out = subprocess.run(
            [sys.executable, box_ctx_bin, "--explain", "--list", "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        topics = [t["topic"] for t in json.loads(list_out)["topics"]]
        for expected in ("network", "docker", "shared-folders", "secrets", "tools", "resources", "wsl-isolation"):
            self.assertIn(expected, topics)

        net_md = subprocess.run(
            [sys.executable, box_ctx_bin, "--explain", "network"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("Inherent Security Risks", net_md)
        self.assertIn("Safest Alternative First", net_md)
        self.assertIn("Lockdown / Revert", net_md)
        self.assertIn("Ollama", net_md)

        docker_json = json.loads(
            subprocess.run(
                [sys.executable, box_ctx_bin, "--explain", "docker", "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        )
        self.assertEqual(docker_json["schemaSection"], "docker")
        self.assertIn("allowBindPrefixes", docker_json["schemaKeys"])
        self.assertTrue(docker_json["liveState"]["enabled"])

        bad_proc = subprocess.run(
            [sys.executable, box_ctx_bin, "--explain", "nonexistent-topic"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad_proc.returncode, 0)
        self.assertIn("Unknown --explain topic", bad_proc.stderr)

    def test_box_context_posture_hardened_baseline_and_relaxed_findings(self):
        env = dict(os.environ, HOME=self.agent_home)
        box_ctx_bin = os.path.join(self.bin_dir, "box-context")

        # 1. Hardened baseline policy + brokered TTL secrets -> hardenedBaseline=True
        hardened_policy = {
            "distroName": "wsl-agent-sandbox",
            "agentUser": self.policy["agentUser"],
            "sharedFolders": [{"name": "docs", "windowsPath": "C:\\docs", "mode": "ro", "allowDockerBind": False}],
            "network": {"blockHostAndLan": True, "egressMode": "allowlist", "allowedDomains": ["api.github.com"]},
            "docker": {
                "enabled": True,
                "allowBindPrefixes": ["/home/agent"],
                "allowBuildKit": False,
                "forceInternalNetwork": True,
                "forceLoopbackPortBindings": True,
                "allowedRegistries": ["docker.io"],
            },
            "resources": {"memoryMax": "8G", "cpuQuota": "200%", "tasksMax": 512},
        }
        hardened_state = {
            "services": {
                "github": {
                    "hosts": ["github.com"],
                    "defaultProfile": "work",
                    "profileDetails": [{"name": "work", "proxyInject": True}],
                    "expiresAt": "2026-12-03T00:00:00Z",
                }
            }
        }
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(hardened_policy, f)
        with open(self.root_state_file, "w", encoding="utf-8") as f:
            json.dump(hardened_state, f)

        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)
        hard_report = json.loads(
            subprocess.run([sys.executable, box_ctx_bin, "--posture", "--json"], env=env, capture_output=True, text=True, check=True).stdout
        )
        self.assertTrue(hard_report["hardenedBaseline"])
        self.assertEqual(hard_report["counts"]["high"], 0)
        self.assertEqual(hard_report["counts"]["medium"], 0)

        # 2. Relaxed policy + non-TTL unbrokered secrets -> high/medium findings with lockdown steps
        relaxed_policy = {
            "distroName": "wsl-agent-sandbox",
            "agentUser": self.policy["agentUser"],
            "sharedFolders": [{"name": "repo", "windowsPath": "C:\\repo", "mode": "rw", "allowDockerBind": True}],
            "network": {"blockHostAndLan": False, "egressMode": "open", "allowedHostPorts": [{"port": 11434, "protocol": "tcp"}]},
            "docker": {
                "enabled": True,
                "forceInternalNetwork": False,
                "allowBuildKit": True,
                "allowCapAdd": ["NET_ADMIN"],
            },
        }
        relaxed_state = {
            "services": {
                "claude": {"envVars": ["ANTHROPIC_API_KEY"]},
            }
        }
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(relaxed_policy, f)
        with open(self.root_state_file, "w", encoding="utf-8") as f:
            json.dump(relaxed_state, f)

        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)
        relax_report = json.loads(
            subprocess.run([sys.executable, box_ctx_bin, "--audit", "--json"], env=env, capture_output=True, text=True, check=True).stdout
        )
        self.assertFalse(relax_report["hardenedBaseline"])
        finding_ids = {item["id"] for item in relax_report["findings"]}
        for expected_id in (
            "network.blockHostAndLan",
            "network.egressMode",
            "sharedFolders.rw",
            "sharedFolders.allowDockerBind",
            "docker.allowCapAdd",
            "docker.forceInternalNetwork",
            "secrets.noTtl",
        ):
            self.assertIn(expected_id, finding_ids)

        md_posture = subprocess.run(
            [sys.executable, box_ctx_bin, "--posture"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("HIGH Findings", md_posture)
        self.assertIn("Lockdown", md_posture)

    def test_instruction_sync_mode_none_default_is_non_destructive_and_cleans_managed_blocks(self):
        claude_md = os.path.join(self.agent_home, ".claude", "CLAUDE.md")
        os.makedirs(os.path.dirname(claude_md), exist_ok=True)
        custom_claude = "# Custom CLAUDE.md\nDo not overwrite me.\n"
        with open(claude_md, "w", encoding="utf-8") as f:
            f.write(custom_claude)

        # Default policy omits agentContext -> defaults to "none"
        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

        with open(claude_md, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), custom_claude)
        self.assertFalse(os.path.exists(os.path.join(self.agent_home, ".gemini", "GEMINI.md")))
        self.assertFalse(os.path.exists(os.path.join(self.agent_home, ".codex", "AGENTS.md")))
        self.assertFalse(os.path.exists(os.path.join(self.agent_home, ".gemini", "skills", "wsl-agent-sandbox", "SKILL.md")))
        self.assertTrue(os.path.isfile(os.path.join(self.state_dir, "context-summary.json")))

        # Enable summary mode, then revert to "none" -> strips managed markers & removes SKILL.md
        summary_policy = dict(self.policy, agentContext={"instructionSyncMode": "summary"})
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(summary_policy, f)
        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)
        self.assertTrue(os.path.isfile(os.path.join(self.agent_home, ".codex", "AGENTS.md")))
        self.assertTrue(os.path.isfile(os.path.join(self.agent_home, ".config", "opencode", "skills", "wsl-agent-sandbox", "SKILL.md")))

        none_policy = dict(self.policy, agentContext={"instructionSyncMode": "none"})
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(none_policy, f)
        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

        with open(claude_md, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), custom_claude)
        self.assertFalse(os.path.exists(os.path.join(self.agent_home, ".codex", "AGENTS.md")))
        self.assertFalse(os.path.exists(os.path.join(self.agent_home, ".config", "opencode", "skills", "wsl-agent-sandbox", "SKILL.md")))

    def test_instruction_sync_mode_skill_only_writes_skills_including_opencode_and_strips_md_markers(self):
        gemini_md = os.path.join(self.agent_home, ".gemini", "GEMINI.md")
        os.makedirs(os.path.dirname(gemini_md), exist_ok=True)
        with open(gemini_md, "w", encoding="utf-8") as f:
            f.write(
                "# User Header\n\n"
                f"{box_sync_context.MARKER_BEGIN}\nold managed block\n{box_sync_context.MARKER_END}\n"
            )

        skill_only_policy = dict(self.policy, agentContext={"instructionSyncMode": "skill-only"})
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(skill_only_policy, f)
        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

        with open(gemini_md, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "# User Header\n")
        self.assertFalse(os.path.exists(os.path.join(self.agent_home, ".claude", "CLAUDE.md")))
        for rel_skill in (
            os.path.join(".gemini", "skills", "wsl-agent-sandbox", "SKILL.md"),
            os.path.join(".claude", "skills", "wsl-agent-sandbox", "SKILL.md"),
            os.path.join(".codex", "skills", "wsl-agent-sandbox", "SKILL.md"),
            os.path.join(".config", "opencode", "skills", "wsl-agent-sandbox", "SKILL.md"),
        ):
            self.assertTrue(os.path.isfile(os.path.join(self.agent_home, rel_skill)))

    def test_instruction_sync_mode_pointer_and_include_posture_hints(self):
        relaxed = dict(
            self.policy,
            network={"blockHostAndLan": False, "egressMode": "open", "allowedHostPorts": []},
            agentContext={"instructionSyncMode": "pointer", "includePostureHints": True},
        )
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(relaxed, f)
        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

        claude_md = os.path.join(self.agent_home, ".claude", "CLAUDE.md")
        with open(claude_md, "r", encoding="utf-8") as f:
            pointer_text = f.read()
        self.assertIn("box-context", pointer_text)
        self.assertIn("Posture notice", pointer_text)
        self.assertLess(len(pointer_text.splitlines()), 10)

        with open(os.path.join(self.state_dir, "SANDBOX_CONTEXT.md"), "r", encoding="utf-8") as f:
            self.assertIn("Security Posture Notice", f.read())

        relaxed["agentContext"] = {"instructionSyncMode": "pointer", "includePostureHints": False}
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(relaxed, f)
        box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

        with open(claude_md, "r", encoding="utf-8") as f:
            self.assertNotIn("Posture notice", f.read())
        with open(os.path.join(self.state_dir, "SANDBOX_CONTEXT.md"), "r", encoding="utf-8") as f:
            self.assertNotIn("Security Posture Notice", f.read())

    def test_mode_transitions_preserve_custom_global_md_byte_for_byte_and_never_touch_workspace_root(self):
        global_custom = {
            os.path.join(self.agent_home, ".claude", "CLAUDE.md"): "# User Global Claude\nKeep custom rule 1.\n",
            os.path.join(self.agent_home, ".gemini", "GEMINI.md"): "# User Global Gemini\nKeep custom rule 2.\n",
            os.path.join(self.agent_home, ".codex", "AGENTS.md"): "# User Global Codex\nKeep custom rule 3.\n",
            os.path.join(self.agent_home, ".config", "opencode", "AGENTS.md"): "# User Global OpenCode\nKeep custom rule 4.\n",
        }
        for path, text in global_custom.items():
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)

        workspace_dir = os.path.join(self.root, "workspace-repo")
        os.makedirs(workspace_dir, exist_ok=True)
        workspace_files = {
            os.path.join(workspace_dir, "CLAUDE.md"): "# Repo CLAUDE\nDo not modify.\n",
            os.path.join(workspace_dir, "GEMINI.md"): "# Repo GEMINI\nDo not modify.\n",
            os.path.join(workspace_dir, "AGENTS.md"): "# Repo AGENTS\nDo not modify.\n",
        }
        for path, text in workspace_files.items():
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)

        prev_cwd = os.getcwd()
        try:
            os.chdir(workspace_dir)
            for mode in ("none", "summary", "pointer", "skill-only", "none"):
                pol = dict(self.policy, agentContext={"instructionSyncMode": mode})
                with open(self.policy_path, "w", encoding="utf-8") as f:
                    json.dump(pol, f)
                box_sync_context.sync_all(self.policy_path, agent_home_override=self.agent_home, bin_dir=self.bin_dir)

                for wpath, wtext in workspace_files.items():
                    with open(wpath, "r", encoding="utf-8") as f:
                        self.assertEqual(f.read(), wtext, f"Workspace file {wpath} altered in mode={mode}")

                for gpath, gtext in global_custom.items():
                    with open(gpath, "r", encoding="utf-8") as f:
                        content = f.read()
                    if mode in ("none", "skill-only"):
                        self.assertEqual(content, gtext, f"Custom global file {gpath} changed in mode={mode}")
                    else:
                        self.assertIn(gtext.strip(), content)
                        self.assertIn(box_sync_context.MARKER_BEGIN, content)
        finally:
            os.chdir(prev_cwd)


if __name__ == "__main__":
    unittest.main()
