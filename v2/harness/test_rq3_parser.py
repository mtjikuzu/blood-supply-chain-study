#!/usr/bin/env python3
"""Self-test for the v2.1 RQ3 strace parser in rq3_strace_v2.py.

Covers split lines, failed syscalls, spawn Process events, argument-position path
extraction, and PID-tree attribution. Run: python3 harness/test_rq3_parser.py
"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rq3_strace_v2 as q

class SplitLines(unittest.TestCase):
    def test_split_clone_and_exec_reassembled_per_pid(self):
        lines = [
            '100 execve("/app", ["/app"], 0x1 /* 3 vars */) = 0\n',
            '100 clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD}, 88 <unfinished ...>\n',
            '101 execve("/bin/child", ["/bin/child"], 0x2 /* 3 vars */ <unfinished ...>\n',
            '100 <... clone3 resumed>)            = 101\n',
            '100 wait4(101,  <unfinished ...>\n',
            '101 <... execve resumed>)            = 0\n',
            '101 openat(AT_FDCWD</tmp>, "/tmp/child.txt", O_RDONLY) = 3</tmp/child.txt>\n',
            '100 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 101\n',
        ]
        recs = q.parse_lines(lines)
        by = {(r["pid"], r["call"]): r for r in recs}
        c = by[("100", "clone3")]
        self.assertTrue(c["joined"])
        self.assertEqual(c["ret"], "101")
        self.assertFalse(c["failed"])
        e = by[("101", "execve")]
        self.assertTrue(e["joined"])
        self.assertEqual(e["ret"], "0")
        self.assertEqual(q.path_from_arg(e["args"][0]), "/bin/child")
        w = by[("100", "wait4")]
        self.assertEqual(w["ret"], "101")
        # order follows the unfinished start, so clone3 precedes the child execve
        self.assertLess(c["order"], e["order"])

    def test_interleaved_unfinished_same_call_different_pids(self):
        lines = [
            '200 openat(AT_FDCWD</w>, "/data/a.txt", O_RDONLY <unfinished ...>\n',
            '201 openat(AT_FDCWD</w>, "/data/b.txt", O_RDONLY <unfinished ...>\n',
            '201 <... openat resumed>) = 4</data/b.txt>\n',
            '200 <... openat resumed>) = -1 ENOENT (No such file or directory)\n',
        ]
        recs = {(r["pid"]): r for r in q.parse_lines(lines)}
        self.assertEqual(q.fs_paths("openat", recs["200"]["args"]), ["/data/a.txt"])
        self.assertTrue(recs["200"]["failed"])
        self.assertEqual(q.fs_paths("openat", recs["201"]["args"]), ["/data/b.txt"])
        self.assertFalse(recs["201"]["failed"])

class FailedSyscalls(unittest.TestCase):
    def test_failed_calls_are_not_observed(self):
        lines = [
            '300 execve("/app", ["/app"], 0x1) = 0\n',
            '300 access("/etc/ld.so.preload", R_OK) = -1 ENOENT (No such file or directory)\n',
            '300 openat(AT_FDCWD</w>, "/secret/denied.txt", O_RDONLY) = -1 EACCES (Permission denied)\n',
            '300 newfstatat(AT_FDCWD</w>, "/data/missing.txt", 0x7f, AT_SYMLINK_NOFOLLOW) = -1 ENOENT (No such file or directory)\n',
            '300 connect(3<socket:[1]>, {sa_family=AF_INET, sin_port=htons(9)}, 16) = -1 ECONNREFUSED (Connection refused)\n',
            '300 execve("/bin/nope", ["/bin/nope"], 0x1) = -1 ENOENT (No such file or directory)\n',
        ]
        root, desc, ev, r = q.analyse(q.parse_lines(lines), {}, {})
        self.assertEqual(root, set())
        self.assertEqual(desc, set())

    def test_successful_call_after_failed_same_path_counts(self):
        lines = [
            '310 execve("/app", ["/app"], 0x1) = 0\n',
            '310 openat(AT_FDCWD</w>, "/data/x.txt", O_RDONLY) = -1 ENOENT (No such file or directory)\n',
            '310 openat(AT_FDCWD</w>, "/data/x.txt", O_WRONLY|O_CREAT) = 3</data/x.txt>\n',
        ]
        root, desc, ev, r = q.analyse(q.parse_lines(lines), {}, {})
        self.assertEqual(root, {"Filesystem"})
        self.assertEqual(ev["counts"]["root"]["Filesystem"], 1)

class SpawnProcess(unittest.TestCase):
    def test_spawn_followed_by_exec_is_process_and_startup_exec_excluded(self):
        lines = [
            '400 execve("/app", ["/app"], 0x1) = 0\n',
            '400 clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD}, 88 <unfinished ...>\n',
            '401 execve("/bin/true", ["/bin/true"], 0x2) = 0\n',
            '400 <... clone3 resumed>) = 401\n',
        ]
        root, desc, ev, r = q.analyse(q.parse_lines(lines), {}, {})
        self.assertEqual(r, "400")
        self.assertEqual(root, {"Process"})
        d = ev["process_detail"]
        self.assertEqual(d["root_spawn"], 1)
        self.assertEqual(d["root_exec"], 0)
        self.assertEqual(d["descendant_exec"], 1)
        self.assertIn("Process", desc)

    def test_thread_clone_and_spawn_without_exec_not_process(self):
        lines = [
            '410 execve("/app", ["/app"], 0x1) = 0\n',
            '410 clone(child_stack=0x7f, flags=CLONE_VM|CLONE_THREAD|CLONE_SIGHAND) = 411\n',
            '410 clone(child_stack=NULL, flags=SIGCHLD) = 412\n',
            '412 exit_group(0)                   = ?\n',
        ]
        root, desc, ev, r = q.analyse(q.parse_lines(lines), {}, {})
        self.assertNotIn("Process", root)
        self.assertEqual(desc, set())

    def test_failed_spawn_not_process(self):
        lines = [
            '420 execve("/app", ["/app"], 0x1) = 0\n',
            '420 clone(child_stack=NULL, flags=SIGCHLD) = -1 EAGAIN (Resource temporarily unavailable)\n',
        ]
        root, desc, ev, r = q.analyse(q.parse_lines(lines), {}, {})
        self.assertEqual(root, set())

class PathPositions(unittest.TestCase):
    def test_openat_uses_second_argument_not_quoted_flags_or_dirfd(self):
        args = q.split_args('AT_FDCWD</work>, "/data/file.txt", O_RDONLY|O_CLOEXEC')
        self.assertEqual(q.fs_paths("openat", args), ["/data/file.txt"])

    def test_open_uses_first_argument(self):
        args = q.split_args('"config.txt", O_RDONLY')
        self.assertEqual(q.fs_paths("open", args), ["config.txt"])

    def test_renameat_uses_source_and_destination(self):
        args = q.split_args('AT_FDCWD</work>, "/data/.tmp", AT_FDCWD</work>, "/data/final.txt"')
        self.assertEqual(q.fs_paths("renameat", args), ["/data/.tmp", "/data/final.txt"])

    def test_rename_uses_both_arguments(self):
        args = q.split_args('"/data/a", "/data/b"')
        self.assertEqual(q.fs_paths("rename", args), ["/data/a", "/data/b"])

    def test_getdents64_uses_fd_annotation(self):
        args = q.split_args('3</data/dir>, 0x55, 32768')
        self.assertEqual(q.fs_paths("getdents64", args), ["/data/dir"])

    def test_quoted_non_path_argument_is_not_taken_as_path(self):
        # execve is not a filesystem syscall; a quoted string in a non-path position of statx must not be used.
        args = q.split_args('AT_FDCWD</work>, "/data/real", 0, STATX_ALL, {stx_mask=STATX_ALL})')
        self.assertEqual(q.fs_paths("statx", args), ["/data/real"])

    def test_escaped_quote_in_path(self):
        args = q.split_args(r'AT_FDCWD</work>, "/data/od\"d.txt", O_RDONLY')
        self.assertEqual(q.fs_paths("openat", args), ['/data/od"d.txt'])

    def test_runtime_paths_filtered(self):
        lines = [
            '500 execve("/app", ["/app"], 0x1) = 0\n',
            '500 openat(AT_FDCWD</w>, "/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY) = 3</usr/lib/x86_64-linux-gnu/libc.so.6>\n',
        ]
        root, desc, ev, r = q.analyse(q.parse_lines(lines), {}, {})
        self.assertEqual(root, set())

class PidTree(unittest.TestCase):
    def test_descendant_and_grandchild_attribution(self):
        lines = [
            '600 execve("/app", ["/app"], 0x1) = 0\n',
            '600 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>\n',
            '601 execve("/bin/child", ["/bin/child"], 0x2) = 0\n',
            '600 <... clone resumed>) = 601\n',
            '601 openat(AT_FDCWD</w>, "/tmp/child_effect.txt", O_WRONLY|O_CREAT) = 3</tmp/child_effect.txt>\n',
            '601 clone(child_stack=NULL, flags=SIGCHLD) = 602\n',
            '602 execve("/bin/grand", ["/bin/grand"], 0x3) = 0\n',
            '602 connect(3<socket:[9]>, {sa_family=AF_INET}, 16) = 0\n',
            '600 openat(AT_FDCWD</w>, "/data/root.txt", O_RDONLY) = 3</data/root.txt>\n',
        ]
        root, desc, ev, r = q.analyse(q.parse_lines(lines), {}, {})
        self.assertEqual(ev["parent_of"], {"601": "600", "602": "601"})
        self.assertEqual(ev["descendants"], ["601", "602"])
        self.assertEqual(root, {"Filesystem", "Process"})  # root file plus root clone spawn
        self.assertEqual(desc, {"Filesystem", "Network", "Process"})
        self.assertEqual(ev["counts"]["root"]["Filesystem"], 1)
        self.assertEqual(ev["counts"]["descendant"]["Filesystem"], 1)

    def test_root_thread_activity_stays_root(self):
        lines = [
            '700 execve("/app", ["/app"], 0x1) = 0\n',
            '700 clone(child_stack=0x7f, flags=CLONE_VM|CLONE_THREAD) = 701\n',
            '701 openat(AT_FDCWD</w>, "/data/thread.txt", O_RDONLY) = 3</data/thread.txt>\n',
        ]
        root, desc, ev, r = q.analyse(q.parse_lines(lines), {}, {})
        self.assertEqual(root, {"Filesystem"})
        self.assertEqual(desc, set())
        self.assertEqual(ev["descendants"], [])

class Baseline(unittest.TestCase):
    def test_baseline_subtraction_is_path_keyed_and_ignores_failed(self):
        base = q.parse_lines([
            '800 execve("/base", ["/base"], 0x1) = 0\n',
            '800 openat(AT_FDCWD</w>, "/data/base.txt", O_RDONLY) = 3</data/base.txt>\n',
            '800 openat(AT_FDCWD</w>, "/data/never.txt", O_RDONLY) = -1 ENOENT (No such file or directory)\n',
        ])
        bfs, bnet = q.baseline_counts(base)
        self.assertEqual(bfs, {("openat", "/data/base.txt"): 1})
        lines = [
            '810 execve("/app", ["/app"], 0x1) = 0\n',
            '810 openat(AT_FDCWD</w>, "/data/base.txt", O_RDONLY) = 3</data/base.txt>\n',
            '810 openat(AT_FDCWD</w>, "/data/payload.txt", O_RDONLY) = 3</data/payload.txt>\n',
        ]
        root, desc, ev, r = q.analyse(q.parse_lines(lines), bfs, bnet)
        self.assertEqual(root, {"Filesystem"})
        self.assertEqual(ev["counts"]["root"]["Filesystem"], 1)

if __name__ == "__main__":
    unittest.main(verbosity=2)
