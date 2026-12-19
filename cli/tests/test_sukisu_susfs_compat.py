"""Regression tests for SukiSU selinux_hide/SUSFS compatibility patches."""
import importlib.util
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/fix_sukisu_susfs.py"


BASE_SOURCE = textwrap.dedent(
    """\
    #include <linux/fs.h>
    #include <linux/mutex.h>

    static struct selinux_state fake_state;
    static bool ksu_selinux_hide_running __read_mostly = false;
    static bool ksu_selinux_hide_enabled __read_mostly = false;

    static ssize_t my_write_context(struct file *file, char *buf, size_t size)
    {
        return 0;
    }

    static ssize_t my_write_access(struct file *file, char *buf, size_t size)
    {
        return 0;
    }

    static int my_setprocattr(const char *name, void *value, size_t size);
    static int __nocfi my_setprocattr(const char *name, void *value, size_t size)
    {
        return 0;
    }
    """
)


class SukiSUSUSFSCompatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("fix_sukisu_susfs", SCRIPT)
        cls.patcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.patcher)

    def patch(self, source):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "selinux_hide.c"
            path.write_text(source, encoding="utf-8")
            changed = []
            self.patcher.patch_selinux_hide(path, changed)
            patched = path.read_text(encoding="utf-8")
            self.assertTrue(changed)

            # The workflow may execute this script more than once; the second
            # pass must be a no-op and must not duplicate the compatibility
            # declarations.
            changed_again = []
            self.patcher.patch_selinux_hide(path, changed_again)
            self.assertEqual(changed_again, [])
            self.assertEqual(path.read_text(encoding="utf-8"), patched)
            return patched

    def test_exports_susfs_hooks_and_adds_preinit_stubs(self):
        patched = self.patch(BASE_SOURCE)

        self.assertNotIn("static ssize_t my_write_context(", patched)
        self.assertNotIn("static ssize_t my_write_access(", patched)
        self.assertNotIn("static int my_setprocattr(", patched)
        self.assertNotIn("static int __nocfi my_setprocattr(", patched)
        self.assertIn("ssize_t my_write_context(", patched)
        self.assertIn("ssize_t my_write_access(", patched)
        self.assertIn("int my_setprocattr(", patched)
        self.assertIn("int __nocfi my_setprocattr(", patched)

        self.assertIn("struct filename;", patched)
        self.assertIn("struct user_arg_ptr;", patched)
        self.assertIn("int ksu_setup_preinit_file(", patched)
        self.assertIn("int ksu_preinit_handle_post_execveat(", patched)
        self.assertNotIn("struct selinux_state static fake_state", patched)
        self.assertIn("struct selinux_state fake_state;", patched)

    def test_fake_state_is_optional_for_newer_sukisu(self):
        source = BASE_SOURCE.replace("static struct selinux_state fake_state;\n", "")
        patched = self.patch(source)

        self.assertNotIn("fake_state", patched)
        self.assertIn("int ksu_setup_preinit_file(", patched)

    def test_runtime_patches_legacy_stop_input_hook(self):
        source = textwrap.dedent(
            """\
            #include <linux/printk.h>
            #include "hook/syscall_event_bridge.h"

            static void stop_init_rc_hook()
            {
                ksu_syscall_table_unhook(__NR_read);
                ksu_syscall_table_unhook(__NR_fstat);
                pr_info("unregister init_rc syscall hook\\n");
            }

            static void ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr, size_t *count_ptr)
            {
            }

            static long (*orig_sys_read)(const struct pt_regs *regs);

            void ksu_stop_input_hook_runtime(void)
            {
                static bool input_hook_stopped = false;
                if (input_hook_stopped) {
                    return;
                }
                input_hook_stopped = true;
                schedule_work(&stop_input_hook_work);
            }

            void __init ksu_ksud_init()
            {
                int ret;

                ksu_syscall_table_hook(__NR_read, ksu_sys_read, &orig_sys_read);
                ksu_syscall_table_hook(__NR_fstat, ksu_sys_fstat, &orig_sys_fstat);

                ret = register_kprobe(&input_event_kp);
                pr_info("ksud: input_event_kp: %d\\n", ret);

                INIT_WORK(&stop_input_hook_work, do_stop_input_hook);
            }
            """
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "ksud_integration.c"
            path.write_text(source, encoding="utf-8")
            changed = []
            self.patcher.patch_runtime(path, changed)
            patched = path.read_text(encoding="utf-8")
            self.assertTrue(changed)

            self.assertIn("DEFINE_STATIC_KEY_TRUE(ksu_is_input_hook_enabled)", patched)
            self.assertIn("void ksu_handle_sys_read(unsigned int fd)", patched)
            self.assertIn("void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr)", patched)
            self.assertIn("ksu input inline hook disabled", patched)
            self.assertIn("using SUSFS inline init.rc hooks", patched)

            changed_again = []
            self.patcher.patch_runtime(path, changed_again)
            self.assertEqual(changed_again, [])
            self.assertEqual(path.read_text(encoding="utf-8"), patched)

    MODERN_SUCOMPAT_HEADER = textwrap.dedent(
        """\
        #ifndef __KSU_H_SUCOMPAT
        #define __KSU_H_SUCOMPAT
        #include <asm/ptrace.h>
        #include <linux/types.h>

        extern bool ksu_su_compat_enabled;

        long ksu_handle_faccessat_sucompat(int orig_nr, struct pt_regs *regs);
        long ksu_handle_stat_sucompat(int orig_nr, struct pt_regs *regs);
        long ksu_handle_execve_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs);
        long ksu_handle_execveat_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs);

        #endif
        """
    )

    MODERN_SUCOMPAT_SOURCE = textwrap.dedent(
        """\
        #include <linux/compiler_types.h>
        #include "feature/sucompat.h"

        bool ksu_su_compat_enabled __read_mostly = true;

        long ksu_handle_stat_sucompat(int orig_nr, struct pt_regs *regs)
        {
            return 0;
        }

        long ksu_handle_execveat_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs)
        {
            return 0;
        }

        // sucompat: permitted process can execute 'su' to gain root access.
        """
    )

    LEGACY_SUCOMPAT_HEADER = textwrap.dedent(
        """\
        #ifndef __KSU_H_SUCOMPAT
        #define __KSU_H_SUCOMPAT
        #include <asm/ptrace.h>
        #include <linux/types.h>

        extern bool ksu_su_compat_enabled;

        int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);

        #endif
        """
    )

    LEGACY_SUCOMPAT_SOURCE = textwrap.dedent(
        """\
        #include <linux/compiler_types.h>
        #include "feature/sucompat.h"

        bool ksu_su_compat_enabled __read_mostly = true;

        int ksu_handle_stat(int *dfd, struct filename **filename, int *flags)
        {
            return 0;
        }

        int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode, int *__unused_flags)
        {
            return 0;
        }
        """
    )

    def patch_sucompat(self, header_source, source_source):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            header = root / "feature/sucompat.h"
            source = root / "feature/sucompat.c"
            header.parent.mkdir()
            header.write_text(header_source, encoding="utf-8")
            source.write_text(source_source, encoding="utf-8")

            changed = []
            self.patcher.patch_sucompat_header(header, changed)
            self.patcher.patch_sucompat_c(source, changed)
            self.assertTrue(changed)
            patched_header = header.read_text(encoding="utf-8")
            patched_source = source.read_text(encoding="utf-8")

            changed_again = []
            self.patcher.patch_sucompat_header(header, changed_again)
            self.patcher.patch_sucompat_c(source, changed_again)
            self.assertEqual(changed_again, [])
            self.assertEqual(header.read_text(encoding="utf-8"), patched_header)
            self.assertEqual(source.read_text(encoding="utf-8"), patched_source)
            return patched_header, patched_source

    def test_modern_sucompat_adds_post_exec_session_hook(self):
        header, source = self.patch_sucompat(
            self.MODERN_SUCOMPAT_HEADER,
            self.MODERN_SUCOMPAT_SOURCE,
        )

        self.assertIn(
            "int ksu_handle_post_execveat_sucompat(int *fd, struct filename **filename_ptr,",
            header,
        )
        self.assertEqual(source.count("int ksu_handle_post_execveat_sucompat("), 1)
        self.assertIn("if (!retval || *retval < 0", source)
        self.assertIn("(void)ksu_install_su_fd();", source)

    def test_legacy_sucompat_adds_post_exec_session_hook(self):
        _, source = self.patch_sucompat(
            self.LEGACY_SUCOMPAT_HEADER,
            self.LEGACY_SUCOMPAT_SOURCE,
        )

        self.assertEqual(source.count("int ksu_handle_post_execveat_sucompat("), 1)
        self.assertIn("if (!retval || *retval < 0", source)
        self.assertIn("(void)ksu_install_su_fd();", source)


if __name__ == "__main__":
    unittest.main()
