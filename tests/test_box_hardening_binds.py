import ast
import os
import re
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOX_HARDENING_SH = os.path.join(REPO_ROOT, "scripts", "linux", "box-hardening.sh")


def load_bind_helpers():
    """Extract and load bind-prefix helper functions directly from box-hardening.sh."""
    with open(BOX_HARDENING_SH, encoding="utf-8") as f:
        content = f.read()
    match = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF\b", content, re.DOTALL)
    if not match:
        raise RuntimeError("Could not locate embedded Python heredoc in box-hardening.sh")
    code = match.group(1)
    # Keep only imports and definitions up to '# --- A.'
    header_part = code.split("# --- A.", 1)[0]
    tree = ast.parse(header_part, filename=BOX_HARDENING_SH)
    # Filter out top-level file/policy loading statements; keep imports, constants, and defs
    kept_nodes = [
        node
        for node in tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef))
        or (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id.isupper() for t in node.targets)
        )
    ]
    module_ast = ast.Module(body=kept_nodes, type_ignores=[])
    ast.fix_missing_locations(module_ast)
    ns = {"agent_uid": 26040}
    exec(compile(module_ast, BOX_HARDENING_SH, "exec"), ns)
    return ns


class TestBoxHardeningBinds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helpers = load_bind_helpers()

    def test_empty_allow_bind_prefixes_produces_no_mappings(self):
        policy = {"docker": {"allowBindPrefixes": []}}
        resolved = self.helpers["resolve_bind_prefixes"](policy, "/home/agent")
        self.assertEqual(resolved, [])

    def test_missing_allow_bind_prefixes_defaults_to_agent_home(self):
        policy = {"docker": {}}
        resolved = self.helpers["resolve_bind_prefixes"](policy, "/home/agent")
        self.assertEqual(resolved, [("/home/agent", "home-agent")])

    def test_subpath_of_home_emits_subpath_not_home(self):
        policy = {"docker": {"allowBindPrefixes": ["/home/agent/work"]}}
        resolved = self.helpers["resolve_bind_prefixes"](policy, "/home/agent")
        self.assertEqual(len(resolved), 1)
        guest_prefix, slug = resolved[0]
        self.assertEqual(guest_prefix, "/home/agent/work")
        self.assertNotEqual(guest_prefix, "/home/agent")
        self.assertTrue(slug.startswith("prefix-"))

    def test_multiple_prefixes_have_distinct_slugs_and_dedup(self):
        policy = {
            "docker": {
                "allowBindPrefixes": [
                    "/home/agent",
                    "/tmp/builds",
                    "/home/agent/",
                ]
            }
        }
        resolved = self.helpers["resolve_bind_prefixes"](policy, "/home/agent")
        self.assertEqual(len(resolved), 2)
        self.assertEqual(resolved[0], ("/home/agent", "home-agent"))
        self.assertEqual(resolved[1][0], "/tmp/builds")
        self.assertTrue(resolved[1][1].startswith("prefix-"))
        self.assertNotEqual(resolved[0][1], resolved[1][1])

    def test_rejects_unsafe_prefixes(self):
        unsafe = [
            "/",
            "/etc",
            "/etc/wsl-agent-sandbox",
            "/root",
            "/proc",
            "/sys",
            "/dev",
            "/boot",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/var",
            "/var/run",
            "/var/spool",
            "/var/lib",
            "/run",
            "/run/box-root",
            "/run/desktop",
            "/mnt",
            "/mnt/c",
            "/shared",
            "/shared/foo",
            "/home/agent/../etc",
            "relative/path",
            "",
        ]
        for bad in unsafe:
            with self.subTest(prefix=bad):
                with self.assertRaises(ValueError):
                    self.helpers["validate_bind_prefix"](bad)

    @unittest.skipIf(os.name == "nt" or not hasattr(os, "getuid"), "POSIX uid/gid and symlink semantics required")
    def test_ensure_bind_prefix_dir_creates_dirs_and_blocks_symlinks(self):
        ensure_dir = self.helpers["ensure_bind_prefix_dir"]
        uid, gid = os.getuid(), os.getgid()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.makedirs(os.path.join(tmpdir, "home", "agent"), exist_ok=True)
            os.makedirs(os.path.join(tmpdir, "tmp"), exist_ok=True)

            ensure_dir("/home/agent/work/app", "/home/agent", uid, gid, root_prefix=tmpdir)
            self.assertTrue(os.path.isdir(os.path.join(tmpdir, "home", "agent", "work", "app")))

            ensure_dir("/tmp/builds", "/home/agent", uid, gid, root_prefix=tmpdir)
            self.assertTrue(os.path.isdir(os.path.join(tmpdir, "tmp", "builds")))

            # Symlink component (intermediate and leaf) must be rejected via O_NOFOLLOW
            os.symlink("/etc", os.path.join(tmpdir, "home", "agent", "evil"))
            with self.assertRaises(ValueError):
                ensure_dir("/home/agent/evil/sub", "/home/agent", uid, gid, root_prefix=tmpdir)
            with self.assertRaises(ValueError):
                ensure_dir("/home/agent/evil", "/home/agent", uid, gid, root_prefix=tmpdir)

            # /var/tmp subpath remains allowed despite /var being disallowed
            self.assertEqual(self.helpers["validate_bind_prefix"]("/var/tmp/builds"), "/var/tmp/builds")

    def test_verify_agent_identity_checks_user_uid_and_gid(self):
        import contextlib
        import io
        from types import SimpleNamespace

        verify = self.helpers["verify_agent_identity"]

        # Exact match passes cleanly
        verify("agent", 26040, 26040, lookup_fn=lambda _: SimpleNamespace(pw_uid=26040, pw_gid=26040))

        # Missing user raises SystemExit(1) with reset guidance
        def missing_user(_name):
            raise KeyError("no such user")

        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            verify("agent", 26040, 26040, lookup_fn=missing_user)
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("does not exist in distro", err.getvalue())
        self.assertIn("reset -Full", err.getvalue())

        # UID or GID divergence fails closed with actionable reset message
        for bad_uid, bad_gid in ((26041, 26040), (26040, 26041)):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
                verify("agent", 26040, 26040, lookup_fn=lambda _: SimpleNamespace(pw_uid=bad_uid, pw_gid=bad_gid))
            self.assertEqual(ctx.exception.code, 1)
            self.assertIn("does not match provisioned Linux user", err.getvalue())
            self.assertIn("reset -Full", err.getvalue())

    def test_build_drvfs_mount_opts_includes_nosuid_nodev(self):
        build_opts = self.helpers["build_drvfs_mount_opts"]

        rw_opts = build_opts("rw", 26040, 26040).split(",")
        self.assertIn("rw", rw_opts)
        self.assertIn("nosuid", rw_opts)
        self.assertIn("nodev", rw_opts)
        self.assertIn("metadata", rw_opts)
        self.assertNotIn("noexec", rw_opts)

        ro_opts = build_opts("ro", 26040, 26040).split(",")
        self.assertIn("ro", ro_opts)
        self.assertIn("nosuid", ro_opts)
        self.assertIn("nodev", ro_opts)
        self.assertIn("noexec", ro_opts)

        with self.assertRaises(ValueError):
            build_opts("invalid", 26040, 26040)

    def test_sync_mount_errors_persists_and_clears(self):
        sync_errors = self.helpers["sync_mount_errors"]
        with tempfile.TemporaryDirectory() as tmpdir:
            err_file = os.path.join(tmpdir, "box-root", "mount-errors")
            sync_errors(["Failed mounting C:\\bad -> /shared/bad (ro): not found"], path=err_file)
            self.assertTrue(os.path.isfile(err_file))
            if os.name != "nt":
                self.assertEqual(os.stat(err_file).st_mode & 0o777, 0o600)
            with open(err_file, encoding="utf-8") as f:
                self.assertIn("Failed mounting", f.read())

            sync_errors([], path=err_file)
            self.assertFalse(os.path.exists(err_file))


if __name__ == "__main__":
    unittest.main()
