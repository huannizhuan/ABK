"""Regression tests for the BakaSU SELinux/SUSFS compatibility patches.

BakaSU removed ``selinux_state.fake_state`` in commit fa12ffde (2026-10-10) and
switched to the ``backup_policydb``/``backup_sidtab`` interface.  The workflow
used to list ``struct selinux_state fake_state;`` as an unconditional required
marker, so every BakaSU revision at or after that commit failed the
"修复 BakaSU SUSFS 源码兼容" step with::

    missing BakaSU SELinux compatibility markers: ['struct selinux_state fake_state;']

These tests pin down that ``fake_state`` stays optional (both source
generations must pass) while the newer-interface guard still rejects a tree
that matches neither generation.
"""
import contextlib
import io
import pathlib
import re
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/build.yml"
PREPARE_SCRIPT = ROOT / ".github" / "scripts" / "prepare-nyasu-build.py"


# --- Real-shaped fixtures -------------------------------------------------
# Legacy BakaSU (e.g. 9dbce02e) declares selinux_state.fake_state and keeps the
# three security_*_with_policy helpers static.
LEGACY_SOURCE = textwrap.dedent(
    """\
    #include <linux/version.h>
    #include <linux/mutex.h>
    #include <linux/lsm_hooks.h>

    static struct selinux_state fake_state;
    static bool ksu_selinux_hide_running __read_mostly = false;
    static bool ksu_selinux_hide_enabled __read_mostly = false;

    static struct selinux_policy *backup_sepolicy;

    static int security_context_to_sid_with_policy(struct selinux_policy *policy, const char *scontext,
                                                   u32 scontext_len, u32 *sid, u32 def_sid, gfp_t gfp_flags,
                                                   u32 *orig_sid_p, int *orig_rc_p)
    {
        return 0;
    }

    static int security_sid_to_context_with_policy(struct selinux_policy *policy, u32 sid, char **scontext,
                                                   u32 *scontext_len)
    {
        return 0;
    }

    static void security_compute_av_user_with_policy(struct selinux_policy *policy, u32 ssid, u32 tsid,
                                                     u16 tclass, struct av_decision *avd)
    {
    }

    static void __nocfi security_compute_av_user(struct selinux_state *state, u32 ssid, u32 tsid,
                                                 u16 tclass, struct av_decision *avd)
    {
    }
    """
)

# New BakaSU (>= 548d1dda) has no fake_state at all; the helpers became
# __maybe_static/static and the policy is carried by backup_policydb/sidtab.
NEW_SOURCE = textwrap.dedent(
    """\
    #include <linux/version.h>
    #include <linux/mutex.h>
    #include <linux/lsm_hooks.h>

    #ifndef __maybe_static
    #define __maybe_static static
    #endif

    static struct page *fake_status = NULL;
    static DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);
    static bool ksu_selinux_hide_running __read_mostly = false;
    static bool ksu_selinux_hide_enabled __read_mostly = false;

    static struct selinux_policy *backup_sepolicy;
    static struct policydb *backup_policydb;
    static struct sidtab *backup_sidtab;

    static int security_context_to_sid_with_policy(struct selinux_policy *policy, const char *scontext,
                                                   u32 scontext_len, u32 *sid, u32 def_sid, gfp_t gfp_flags,
                                                   u32 *orig_sid_p, int *orig_rc_p)
    {
        return ksu_security_context_to_sid(backup_policydb, backup_sidtab, &policy->policydb,
                                          policy->sidtab, scontext, scontext_len, sid, def_sid,
                                          gfp_flags, orig_sid_p, orig_rc_p);
    }

    static int security_sid_to_context_with_policy(struct selinux_policy *policy, u32 sid, char **scontext,
                                                    u32 *scontext_len)
    {
        return ksu_security_sid_to_context(backup_policydb, backup_sidtab, sid, scontext, scontext_len);
    }

    static void security_compute_av_user_with_policy(struct selinux_policy *policy, u32 ssid, u32 tsid,
                                                     u16 tclass, struct av_decision *avd)
    {
        ksu_security_compute_av_user(backup_policydb, backup_sidtab, ssid, tsid, tclass, avd);
    }

    static void __nocfi security_compute_av_user(struct selinux_state *state, u32 ssid, u32 tsid,
                                                  u16 tclass, struct av_decision *avd)
    {
    }
    """
)

# A tree that matches neither generation: no fake_state, no new interface.
BROKEN_SOURCE = textwrap.dedent(
    """\
    #include <linux/version.h>

    static bool ksu_selinux_hide_running __read_mostly = false;
    static bool ksu_selinux_hide_enabled __read_mostly = false;
    static struct page *fake_status = NULL;
    static DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);

    void initialize_fake_status(void)
    {
    }

    static void __nocfi security_compute_av_user(struct selinux_state *state, u32 ssid, u32 tsid,
                                                 u16 tclass, struct av_decision *avd)
    {
    }
    """
)


# BakaSU 2b558ca5 (2026-11-22) split selinux_hide into a directory. The main
# file keeps the fake_status family and #includes its siblings; the
# _with_policy helpers stay static in selinux_hide_auto.c.
SPLIT_MAIN_SOURCE = textwrap.dedent(
    """\
    #include <linux/version.h>
    #include <linux/jump_label.h>

    #ifdef KSU_COMPAT_USE_STATIC_KEY
    __maybe_static DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);
    #else
    static bool fake_status_initialize_key __read_mostly = false;
    #endif

    __maybe_static struct page *fake_status = NULL;
    __maybe_static void initialize_fake_status();

    __maybe_static bool ksu_selinux_hide_running __read_mostly = false;
    __maybe_static bool ksu_selinux_hide_enabled __read_mostly = false;

    void initialize_fake_status(void)
    {
    }

    #include "selinux_hide_auto.c"
    """
)

SPLIT_AUTO_SOURCE = textwrap.dedent(
    """\
    static struct policydb *backup_policydb = NULL;
    static struct sidtab *backup_sidtab = NULL;

    static int security_context_to_sid_with_policy(struct selinux_policy *policy, const char *scontext,
                                                   u32 scontext_len, u32 *sid)
    {
        return ksu_security_context_to_sid(backup_policydb, backup_sidtab, scontext, scontext_len, sid);
    }

    static void security_compute_av_user_with_policy(struct selinux_policy *policy, u32 ssid, u32 tsid,
                                                     u16 tclass, struct av_decision *avd)
    {
    }
    """
)


def load_selinux_hide_namespace():
    """Extract the patcher plus its helpers (path resolution, include expansion)."""
    workflow = WORKFLOW.read_text(encoding="utf-8")
    start = workflow.index("          def preprocessor_delta(")
    end = workflow.index("          def patch_bakasu_rules(path):")
    source = textwrap.dedent(workflow[start:end])
    namespace = {"re": re, "Path": Path}
    exec(compile(source, "<patch_bakasu_selinux_hide>", "exec"), namespace)
    return namespace


def load_selinux_hide_patcher():
    """Extract patch_bakasu_selinux_hide() from build.yml without importing YAML.

    The function lives inside an inline ``python3 <<'PY'`` heredoc, so it is cut
    out textually along with the helpers it calls, de-indented, and exec'd with
    the names it relies on.
    """
    return load_selinux_hide_namespace()["patch_bakasu_selinux_hide"]


class BakaSUSelinuxHideCompatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")
        # staticmethod: a plain function class attribute would bind self as the
        # first positional argument and shadow the ``path`` parameter.
        cls.patch_fn = staticmethod(load_selinux_hide_patcher())

    @property
    def required_block(self):
        """The literal contents of the verify step's ``required`` tuple."""
        start = self.workflow.index("          def patch_bakasu_selinux_hide(path):")
        end = self.workflow.index("          def patch_bakasu_rules(path):")
        body = self.workflow[start:end]
        return body.split("required = (", 1)[1].split("\n              )", 1)[0]

    def patch(self, source):
        import tempfile

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "selinux_hide.c"
            path.write_text(source, encoding="utf-8")
            self.patch_fn(path)
            patched = path.read_text(encoding="utf-8")

            # The workflow may run this step twice; a second pass must be stable.
            path.write_text(patched, encoding="utf-8")
            self.patch_fn(path)
            self.assertEqual(path.read_text(encoding="utf-8"), patched)
            return patched

    def test_fake_state_is_not_an_unconditional_required_marker(self):
        """Legacy-only symbols must not gate the verify step.

        BakaSU >= fa12ffde has no selinux_state.fake_state; requiring it breaks
        every newer revision.
        """
        required_block = self.required_block
        self.assertNotIn(
            "struct selinux_state fake_state;",
            required_block,
            "fake_state must stay optional: newer BakaSU no longer declares it",
        )
        # The fake_status family is what simonpunk's SUSFS patch really uses, so
        # it has to stay mandatory.
        for marker in (
            "DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);",
            "struct page *fake_status = NULL;",
            "bool ksu_selinux_hide_enabled __read_mostly",
            "bool ksu_selinux_hide_running __read_mostly",
            "void initialize_fake_status(",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, required_block)

    def test_legacy_source_keeps_exports(self):
        patched = self.patch(LEGACY_SOURCE)

        self.assertIn("struct selinux_state fake_state;", patched)
        self.assertNotRegex(patched, r"(?m)^\s*(?:static|__maybe_static)\s+struct\s+selinux_state\s+fake_state\s*;")
        for symbol in (
            "int security_context_to_sid_with_policy(",
            "int security_sid_to_context_with_policy(",
            "bool ksu_selinux_hide_running __read_mostly = false;",
            "bool ksu_selinux_hide_enabled __read_mostly = false;",
        ):
            with self.subTest(symbol=symbol):
                self.assertIn(symbol, patched)
                self.assertNotRegex(
                    patched,
                    r"(?m)^\s*(?:static|__maybe_static)\s+" + re.escape(symbol),
                )

    def test_new_source_passes_without_fake_state(self):
        """The regression: a fake_state-free tree must not fail verification."""
        patched = self.patch(NEW_SOURCE)

        self.assertNotIn("fake_state;", patched.replace("fake_status", ""))
        self.assertEqual(0, patched.count("struct selinux_state fake_state;"))
        # fake_status family gets exported for the SUSFS patch.
        self.assertIn("DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);", patched)
        self.assertIn("struct page *fake_status = NULL;", patched)
        self.assertIn("void initialize_fake_status(void)", patched)
        self.assertNotRegex(patched, r"(?m)^\s*(?:static|__maybe_static)\s+DEFINE_STATIC_KEY_FALSE")
        self.assertNotRegex(patched, r"(?m)^\s*(?:static|__maybe_static)\s+struct\s+page\s*\*\s*fake_status")
        # The backup_policydb/backup_sidtab interface is what replaces fake_state.
        self.assertIn("backup_policydb", patched)
        self.assertIn("backup_sidtab", patched)
        self.assertIn("ksu_security_context_to_sid(", patched)

    def test_source_matching_neither_generation_fails(self):
        """Guard against a silent pass when upstream restructures again."""
        import tempfile

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "selinux_hide.c"
            path.write_text(BROKEN_SOURCE, encoding="utf-8")
            with self.assertRaises(SystemExit) as caught:
                self.patch_fn(path)
        self.assertIn("backup_policydb", str(caught.exception))


class BakaSUWorkflowHardeningTests(unittest.TestCase):
    """The install and patch steps must not fail silently."""

    @classmethod
    def setUpClass(cls):
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")

    def step_body(self, name):
        match = re.search(
            rf"(?ms)^      - name: {re.escape(name)}\n.*?^        run: \|\n"
            rf"(?P<body>.*?)(?=^      - name: |\Z)",
            self.workflow,
        )
        self.assertIsNotNone(match, f"step not found: {name}")
        return match.group("body")

    def test_bakasu_install_verifies_the_requested_ref(self):
        properties = (ROOT / "root-providers" / "bakasu" / "module.prop").read_text(encoding="utf-8")
        self.assertRegex(properties, r"(?m)^rootRepository=https://github\.com/Baka-SU/BakaSU\.git$")
        self.assertRegex(properties, r"(?m)^rootCommit=[0-9a-f]{40}$")
        self.assertIn("abkVariant=BakaSU", properties)

        # The build must check out the pinned commit and verify HEAD afterwards.
        checkout = PREPARE_SCRIPT.read_text(encoding="utf-8").split("def checkout_provider(", 1)[1].split("\ndef ", 1)[0]
        self.assertIn('re.fullmatch("[a-f0-9]{40}", commit)', checkout)
        self.assertIn('git(destination, "checkout", "-B", "main", commit)', checkout)
        self.assertIn('git(destination, "rev-parse", "HEAD").strip() != commit', checkout)
        self.assertIn("源码版本不匹配", checkout)

    def test_susfs_skeleton_patch_failure_is_not_ignored(self):
        body = self.step_body("应用 SUSFS 补丁")
        self.assertIn("patch_rc", body)
        self.assertIn('if [ ! -f ./fs/susfs.c ]', body)
        # The bare ``|| true`` on the 50_add invocation must be gone.
        self.assertNotRegex(
            body,
            r"patch -p1 < \"50_add_susfs_in_gki-[^\"]*\.patch\" \|\| true",
        )
        self.assertIn("::error::50_add SUSFS 骨架补丁未生效", body)

    def test_kernel_config_summary_step_exists_and_gates_key_options(self):
        body = self.step_body("导出内核配置摘要")
        for option in (
            "CONFIG_ZRAM",
            "CONFIG_ZSMALLOC",
            "CONFIG_CRYPTO_LZ4HC",
            "CONFIG_CRYPTO_LZ4K",
            "CONFIG_CRYPTO_LZ4KD",
            "CONFIG_CRYPTO_842",
            "CONFIG_TCP_CONG_BBR",
            "CONFIG_IP_SET",
            "CONFIG_NETFILTER_XT_SET",
            "CONFIG_KSU",
            "CONFIG_KSU_SUSFS",
        ):
            with self.subTest(option=option):
                self.assertIn(option, body)
        # Every gated option must be behind the switch that actually writes it,
        # otherwise a build that legitimately leaves it off fails the gate.
        self.assertIn('if [ "${{ inputs.use_zram }}" = "true" ]', body)
        self.assertIn('if [ "${{ inputs.use_networking }}" = "true" ]', body)
        self.assertIn('if [ "${{ inputs.enable_susfs }}" = "true" ]', body)
        self.assertIn('required_opts="CONFIG_KSU"', body)
        # KVM is recorded for the report but must not fail the build: ABK ships
        # container virtualisation (Droidspaces), not CONFIG_KVM.
        info_block = body.split("info_opts=", 1)[1].split('"', 2)[1]
        self.assertIn("CONFIG_KVM", info_block)
        self.assertNotIn("CONFIG_KVM\n", body.split("required_opts=", 1)[1].split("info_opts=", 1)[0])

        # The summary and the raw config have to reach the artifact.
        upload = self.workflow.split("- name: 上传构建产物", 1)[1].split("- name: 上传补丁冲突文件", 1)[0]
        self.assertIn("kernel-config-summary.txt", upload)
        self.assertIn(".config", upload)

    def test_kernel_config_summary_probes_under_kernel_root(self):
        """The step has no working-directory, so bare relative probes miss.

        The kernel is built with O=$KERNEL_ROOT/out/<android>-<kernel>/common,
        so the summary step has to try KERNEL_ROOT first; otherwise it always
        reports 未找到 .config and the artifact gets an empty table.
        """
        body = self.step_body("导出内核配置摘要")
        self.assertIn('KROOT="${KERNEL_ROOT:-}"', body)
        self.assertIn("${KROOT:+$KROOT/}out/", body)
        # The cp must not abort the step: it runs before the summary is written.
        self.assertIn('cp -f "$CONFIG_OUTPUT" ./', body)
        self.assertIn("|| echo", body.split('cp -f "$CONFIG_OUTPUT"', 1)[1].split("\n", 1)[0])

    def test_kernel_config_summary_survives_missing_options(self):
        """The step's shell is `bash -e`, so a non-matching grep aborts it.

        Without `|| true`, grep returning 1 inside a command substitution kills
        the step before the table or the MISSING line is printed, which hides
        the real cause.
        """
        body = self.step_body("导出内核配置摘要")
        for option_loop in ("required_opts", "info_opts"):
            with self.subTest(loop=option_loop):
                chunk = body.split(f"for opt in ${option_loop}; do", 1)[1].split("done", 1)[0]
                self.assertIn("|| true)", chunk)


class BakaSUSplitLayoutCompatTests(unittest.TestCase):
    """BakaSU >= 2b558ca5 moved selinux_hide.c into its own directory.

    Two independent regressions came with that move: the hard-coded path no
    longer exists (build aborts), and the version guard read only the main file
    so it could not see ksu_security_context_to_sid() in selinux_hide_auto.c.
    """

    @classmethod
    def setUpClass(cls):
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")
        cls.namespace = load_selinux_hide_namespace()
        cls.patch_fn = staticmethod(cls.namespace["patch_bakasu_selinux_hide"])
        cls.resolve_fn = staticmethod(cls.namespace["resolve_bakasu_selinux_hide"])

    def test_resolver_finds_both_layouts(self):
        import tempfile

        for relative in ("feature/selinux_hide.c", "feature/selinux_hide/selinux_hide.c"):
            with self.subTest(layout=relative), tempfile.TemporaryDirectory() as temp:
                kernel_dir = Path(temp)
                target = kernel_dir / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(SPLIT_MAIN_SOURCE, encoding="utf-8")
                self.assertEqual(target, self.resolve_fn(kernel_dir))

    def test_resolver_reports_both_candidates_when_absent(self):
        import tempfile

        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(SystemExit) as caught:
                self.resolve_fn(Path(temp))
        message = str(caught.exception)
        self.assertIn("feature/selinux_hide.c", message)
        self.assertIn("feature/selinux_hide/selinux_hide.c", message)

    def test_split_layout_patches_through_the_include(self):
        """The guard must see ksu_security_context_to_sid() in the included file."""
        import tempfile

        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / "feature/selinux_hide"
            directory.mkdir(parents=True)
            main = directory / "selinux_hide.c"
            main.write_text(SPLIT_MAIN_SOURCE, encoding="utf-8")
            (directory / "selinux_hide_auto.c").write_text(SPLIT_AUTO_SOURCE, encoding="utf-8")

            self.patch_fn(main)
            patched = main.read_text(encoding="utf-8")

            # The fake_status family the SUSFS skeleton patch links against is exported.
            self.assertNotIn("__maybe_static struct page *fake_status", patched)
            self.assertIn("struct page *fake_status", patched)
            self.assertIn("void initialize_fake_status(void);", patched)

            # The main file never defined the _with_policy helper, so the export
            # assertion must not fire for split layouts.
            self.assertNotIn("security_compute_av_user_with_policy", patched)

            # A second pass over the same tree has to be a no-op.
            self.patch_fn(main)
            self.assertEqual(main.read_text(encoding="utf-8"), patched)

    def test_compute_av_user_export_is_gated_on_local_definition(self):
        """Only layouts that define the helper locally get the export assertion."""
        body = self.workflow
        start = body.index("          def patch_bakasu_selinux_hide(path):")
        end = body.index("          def patch_bakasu_rules(path):")
        patcher = body[start:end]
        self.assertIn('if "security_compute_av_user_with_policy" in original:', patcher)

    def test_workflow_uses_the_resolver_not_a_hard_coded_path(self):
        self.assertIn("resolve_bakasu_selinux_hide(kernel_dir)", self.workflow)
        self.assertNotIn(
            'selinux_hide_c = kernel_dir / "feature/selinux_hide.c"',
            self.workflow,
        )

    def test_workflow_probes_both_selinux_hide_layouts(self):
        step = self.workflow.split("      - name: 修复 BakaSU SUSFS 源码兼容\n", 1)[1].split("      - name: ", 1)[0]
        self.assertIn("BAKASU_SELINUX_HIDE_PATHS = (", step)
        self.assertIn('"feature/selinux_hide.c",', step)
        self.assertIn('"feature/selinux_hide/selinux_hide.c",', step)
        self.assertIn("resolve_bakasu_selinux_hide(kernel_dir)", step)

        # Upstream local rebuild.sh now only supports None/NyaSU; BakaSU layout
        # probing must live in the workflow instead of the removed script path.
        for script in (
            ROOT / "new_test/rebuild.sh",
            ROOT / "desktop/assets/local_build/rebuild.sh",
        ):
            with self.subTest(script=script.name):
                text = script.read_text(encoding="utf-8")
                self.assertNotIn("feature/selinux_hide/selinux_hide.c", text)
                self.assertNotIn('selinux_hide_c = kernel_dir / "feature/selinux_hide.c"', text)


def load_statx_heal_script():
    """Extract the fs/stat.c self-heal script body from build.yml.

    The script lives in an inline ``python3 - <<'PY'`` heredoc; it is cut out
    textually, de-indented, and returned as source (not exec'd) so tests can
    run it against a rooted ``pathlib`` shim instead of chdir-ing.
    """
    workflow = WORKFLOW.read_text(encoding="utf-8")
    marker = "这里按「声明在、使用不在」自愈"
    start = workflow.index(marker)
    start = workflow.index("          python3 - <<'PY'", start)
    end = workflow.index("\n          PY", start)
    body = textwrap.dedent(workflow[start + len("          python3 - <<'PY'\n"):end])
    return body


STATX_PRISTINE = textwrap.dedent(
    """\
    #include <linux/susfs_def.h>

    static int vfs_statx(int dfd, const char __user *filename, int flags,
                         struct kstat *stat, u32 request_mask, unsigned int query_flags)
    {
        struct path path;
        unsigned lookup_flags = 0;
        int error;
    #ifdef CONFIG_KSU_SUSFS
        struct filename *fname = NULL;
    #endif

    retry:
        error = user_path_at(dfd, filename, lookup_flags, &path);
        if (error)
            goto out;

        error = vfs_getattr(&path, stat, request_mask, flags);
        if (error)
            goto out_path;
        if (stat->result_mask & STATX_SUS_KSTAT) {
            stat->result_mask &= ~STATX_SUS_KSTAT;
        }
        stat->mnt_id = real_mount(path.mnt)->mnt_id;
        stat->result_mask |= STATX_MNT_ID;
        if (path.mnt->mnt_root == path.dentry)
            stat->attributes |= STATX_ATTR_MOUNT_ROOT;
    out_path:
        path_put(&path);
        return error;
    }
    """
)


class StatxSelfHealBypassTests(unittest.TestCase):
    """Regression tests for the fs/stat.c self-heal block in build.yml."""

    @classmethod
    def setUpClass(cls):
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")
        cls.heal_body = load_statx_heal_script()

    def heal_into(self, text):
        """Run the heal script against ``fs/stat.c`` inside a temp root.

        The workflow script resolves ``fs/stat.c`` relatively; instead of
        chdir-ing (which misbehaves under some runners) a rooted ``pathlib``
        shim resolves the relative path into the temp root.
        """
        import tempfile

        class RootedPathlib:
            def __init__(self, root):
                self._root = Path(root)

            def Path(self, arg):
                resolved = Path(arg)
                return resolved if resolved.is_absolute() else self._root / resolved

        with tempfile.TemporaryDirectory() as temp:
            stat_c = Path(temp) / "fs" / "stat.c"
            stat_c.parent.mkdir(parents=True, exist_ok=True)
            stat_c.write_text(text, encoding="utf-8")
            # The script opens with ``import pathlib`` which would clobber a
            # pre-seeded shim, so neutralize it textually: the shim is then
            # injected as ``pathlib`` in the exec namespace instead.
            body = self.heal_body.replace("import pathlib\n", "", 1)
            namespace = {"pathlib": RootedPathlib(temp)}
            with contextlib.redirect_stdout(io.StringIO()) as out:
                try:
                    exec(compile(body, "<statx_self_heal>", "exec"), namespace)
                except SystemExit:
                    pass
            return stat_c.read_text(encoding="utf-8"), out.getvalue()

    def heal_lines(self, text):
        # The heal script operates on exact "\t"-indented upstream text; the
        # textwrap.dedent fixtures use spaces, so swap them back per line.
        return self.heal_into(text.replace("    ", "\t"))

    def test_heal_adds_bypass_and_is_idempotent(self):
        healed, out = self.heal_lines(STATX_PRISTINE)
        self.assertIn("putname(fname);", healed)
        self.assertIn("goto bypass_orig_flow;", healed)
        self.assertIn("bypass_orig_flow:", healed)
        self.assertIn("已自愈 fs/stat.c 的 SUSFS statx 使用段", out)
        self.assertIn("已自愈 fs/stat.c 的 SUS_KSTAT bypass 段", out)
        # Second run on the healed tree must be a no-op.
        again, again_out = self.heal_lines(healed)
        self.assertEqual(again, healed)
        self.assertNotIn("已自愈", again_out)

    def test_fully_patched_tree_is_left_untouched(self):
        # Simulate a tree where the upstream 50_add hunks landed cleanly: the
        # retry: block carries the SUSFS flow (putname) and the SUS_KSTAT guard
        # plus ``bypass_orig_flow:`` label bracket ``mnt_id``/``STATX_MNT_ID``,
        # exactly as hunk #5 writes them — the heal must change nothing.
        fully = STATX_PRISTINE.replace("    ", "\t")
        fully = fully.replace(
            "retry:\n"
            "\terror = user_path_at(dfd, filename, lookup_flags, &path);\n"
            "\tif (error)\n"
            "\t\tgoto out;\n",
            "retry:\n"
            "#ifdef CONFIG_KSU_SUSFS\n"
            "\tfname = getname_flags(filename, lookup_flags, NULL);\n"
            "\n"
            "\tif (likely(susfs_is_current_proc_no_su()))\n"
            "\t\tgoto orig_flow;\n"
            "\n"
            "\tif (static_branch_likely(&ksu_su_compat_enabled)) {\n"
            "\t\tif (unlikely(__ksu_is_allow_uid_for_current(current_uid().val)))\n"
            "\t\t\tksu_handle_stat(&dfd, &fname, &flags);\n"
            "\t}\n"
            "\n"
            "orig_flow:\n"
            "\terror = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n"
            "\tputname(fname);\n"
            "#else\n"
            "\terror = user_path_at(dfd, filename, lookup_flags, &path);\n"
            "#endif\n"
            "\tif (error)\n"
            "\t\tgoto out;\n",
        )
        fully = fully.replace(
            "\terror = vfs_getattr(&path, stat, request_mask, flags);\n"
            "\tif (error)\n"
            "\t\tgoto out_path;\n"
            "\tif (stat->result_mask & STATX_SUS_KSTAT) {\n"
            "\t\tstat->result_mask &= ~STATX_SUS_KSTAT;\n"
            "\t}\n"
            "\tstat->mnt_id = real_mount(path.mnt)->mnt_id;\n",
            "\terror = vfs_getattr(&path, stat, request_mask, flags);\n"
            "\n"
            "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
            "\tif (stat->result_mask & (STATX_SUS_KSTAT_FUSE | STATX_SUS_KSTAT)) {\n"
            "\t\tstat->result_mask &= ~(STATX_SUS_KSTAT_FUSE | STATX_SUS_KSTAT);\n"
            "\t\tgoto bypass_orig_flow;\n"
            "\t}\n"
            "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
            "\tstat->mnt_id = real_mount(path.mnt)->mnt_id;\n"
            "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
            "bypass_orig_flow:\n"
            "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n",
        )
        untouched, out = self.heal_lines(fully)
        self.assertEqual(untouched, fully)
        self.assertNotIn("::warning::", out)

    def test_missing_bypass_anchor_warns_and_skips(self):
        source = STATX_PRISTINE.replace("    ", "\t").replace(
            "\tstat->mnt_id = real_mount(path.mnt)->mnt_id;\n", ""
        )
        healed, out = self.heal_lines(source)
        # Segment A still heals; segment B warns and skips.
        self.assertIn("putname(fname);", healed)
        self.assertNotIn("bypass_orig_flow:", healed)
        self.assertIn("::warning::fs/stat.c SUS_KSTAT bypass 段与预期上下文不匹配", out)

    def test_workflow_heal_block_covers_both_segments(self):
        self.assertIn("bypass_orig_flow:", self.workflow)
        self.assertIn("STATX_SUS_KSTAT_FUSE", self.workflow)
        self.assertIn("已自愈 fs/stat.c 的 SUS_KSTAT bypass 段", self.workflow)


if __name__ == "__main__":
    unittest.main()
