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
import re
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/build.yml"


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


def load_selinux_hide_patcher():
    """Extract patch_bakasu_selinux_hide() from build.yml without importing YAML.

    The function lives inside an inline ``python3 <<'PY'`` heredoc, so it is cut
    out textually along with the helpers it calls, de-indented, and exec'd with
    the names it relies on.
    """
    workflow = WORKFLOW.read_text(encoding="utf-8")
    start = workflow.index("          def preprocessor_delta(")
    end = workflow.index("          def patch_bakasu_rules(path):")
    source = textwrap.dedent(workflow[start:end])
    namespace = {"re": re, "Path": Path}
    exec(compile(source, "<patch_bakasu_selinux_hide>", "exec"), namespace)
    return namespace["patch_bakasu_selinux_hide"]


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
        body = self.step_body("添加 KernelSU")
        bakasu = body.split('"BakaSU")', 1)[1].split(";;", 1)[0]

        # No more unchecked pipe-to-bash.
        self.assertNotIn("| bash -s", bakasu)
        self.assertIn('-o "$setup_script"', bakasu)
        # curl must fail on HTTP errors instead of feeding bash an error page.
        self.assertIn("curl -fLSs", bakasu)
        # Upstream setup.sh swallows a bad checkout, so it has to be neutralised.
        self.assertIn("sed -i", bakasu)
        self.assertIn("Checkout default branch", bakasu)
        # And the resulting HEAD has to be checked against the request.
        self.assertIn("requested_head", bakasu)
        self.assertIn("resolved_head", bakasu)
        self.assertIn('"$requested_head" != "$resolved_head"', bakasu)
        self.assertIn("exit 1", bakasu)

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


if __name__ == "__main__":
    unittest.main()
