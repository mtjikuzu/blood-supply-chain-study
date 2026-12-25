"""Shared v2 corpus layout. Contains NO labels, tiers or class names.

Transition definitions live in ../manifest_v2.json (blind) and ../answer_key_v2.json (labels).
"""
import os

V2 = os.environ.get("SC2_V2_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STUDY = os.path.dirname(V2)
CORPUS = os.path.join(V2, "corpus")
FIX = os.environ.get("SC2_FIXTURE_DIR") or os.path.join(CORPUS, "fixtures")
BLOOD_REPOS = os.path.join(CORPUS, "blood", "repos")
BLOOD_SNAP = os.path.join(CORPUS, "blood", "snapshots")
BLOOD_WS = os.path.join(CORPUS, "blood", "workspaces")
GO = os.path.join(CORPUS, "go")
RUST = os.path.join(CORPUS, "rust")
BLOOD_BIN = os.path.join(STUDY, "toolchain", "blood-0.0.22", "blood")
CAPSLOCK = os.path.join(STUDY, "toolchain", "bin", "capslock")
GEIGER = os.path.join(STUDY, "toolchain", "cargo-root", "bin", "cargo-geiger")
RESULTS = os.path.join(V2, "results")
LIBS = ["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"]
# Consumer Dep caps equal the library's v1.0 authority (v1 RULES.md section 1).
BASE_AUTH = {"p1": [], "p2": [], "p3": [], "p4": [], "p5": ["Stdio"], "p6": ["Fs"], "p7": ["Env"], "p8": ["Net", "Clock"],
             "procbase": ["Process"]}

def blood_snapshot(lib, ver):
    return os.path.join(BLOOD_SNAP, lib, ver)

def is_workspace_version(lib, ver):
    return os.path.exists(os.path.join(blood_snapshot(lib, ver), "WORKSPACE_PATH_DEP"))
