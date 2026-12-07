#!/usr/bin/env python3
"""Smoke tests for cyberkit. Stdlib only: python3 -m unittest discover tests -v"""
import importlib.util
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, "cyberkit.py")


def load():
    spec = importlib.util.spec_from_file_location("cyberkit", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStructure(unittest.TestCase):
    def setUp(self):
        self.ck = load()

    def test_modules_present(self):
        self.assertGreaterEqual(len(self.ck.TOOLS), 80)

    def test_every_module_has_help(self):
        missing = [t["key"] for t in self.ck.TOOLS if t["key"] not in self.ck.HELP]
        self.assertEqual(missing, [], "modules without a HELP entry: %s" % missing)

    def test_registry_keys_unique(self):
        keys = [t["key"] for t in self.ck.TOOLS]
        self.assertEqual(len(keys), len(set(keys)))

    def test_registry_lookup_matches(self):
        for t in self.ck.TOOLS:
            self.assertIs(self.ck.TOOL_BY_KEY[t["key"]], t)

    def test_every_category_has_a_tab(self):
        for t in self.ck.TOOLS:
            self.assertIn(t["cat"], self.ck.CAT_ORDER)

    def test_fields_have_defaults(self):
        for t in self.ck.TOOLS:
            for key, label, default in t["fields"]:
                self.assertTrue(key)
                self.assertIsInstance(label, str)
                self.assertIsInstance(default, str)


class TestPlanner(unittest.TestCase):
    def setUp(self):
        self.ck = load()

    def test_plan_finds_module(self):
        plan = self.ck._ai_plan("port scan 10.0.0.1")
        self.assertIsNotNone(plan)
        self.assertEqual(plan["key"], "portscan")

    def test_plan_extracts_host(self):
        plan = self.ck._ai_plan("scan 10.0.0.5 ports 22")
        self.assertEqual(plan["cfg"]["host"], "10.0.0.5")

    def test_plan_ignores_ip_octets_as_ports(self):
        plan = self.ck._ai_plan("tls cert on 10.0.0.1")
        self.assertEqual(plan["cfg"]["port"], "443")

    def test_plan_respects_explicit_values(self):
        plan = self.ck._ai_plan("portscan host=192.168.1.9 ports=8080")
        self.assertEqual(plan["cfg"]["host"], "192.168.1.9")
        self.assertEqual(plan["cfg"]["ports"], "8080")

    def test_command_uses_only_real_fields(self):
        plan = self.ck._ai_plan("scan 10.0.0.1 top ports")
        cmd = self.ck._ai_cmd_text(plan)
        self.assertIn("python3 cyberkit.py portscan", cmd)
        for token in cmd.split()[3:]:
            self.assertIn("=", token)

    def test_operator_chain_has_steps(self):
        steps = self.ck._ai_op("scan 10.0.0.0/24 then grab banners")
        self.assertGreaterEqual(len(steps), 2)
        self.assertEqual(steps[0]["key"], "portscan")

    def test_chain_playbook_for_wifi(self):
        steps = self.ck._ai_op("crack the wifi password")
        keys = [s["key"] for s in steps]
        self.assertIn("handshake", keys)
        self.assertIn("wpacrack", keys)

    def test_question_is_not_imperative(self):
        self.assertFalse(self.ck._ai_imperative("what does softap do?"))


class TestLab(unittest.TestCase):
    def setUp(self):
        self.ck = load()

    def test_phone_normalises(self):
        r = self.ck._lab_phone("0917 123 4567")
        self.assertIsNotNone(r)
        self.assertTrue(r["e164"].startswith("+63"))
        self.assertTrue(r["valid"])

    def test_phone_rejects_garbage(self):
        self.assertIsNone(self.ck._lab_phone("not a number"))

    def test_entropy_of_text(self):
        # low entropy for repetitive text, high for random-looking bytes
        self.assertLess(self.ck._lab_entropy(b"a" * 512), 1.0)
        self.assertGreater(self.ck._lab_entropy(bytes(range(256)) * 4), 7.0)

    def test_scriptscan_never_executes(self):
        src = open(TOOL, "r", encoding="utf-8", errors="replace").read()
        self.assertIn("nothing executed", src)
        self.assertNotIn("exec(__import__", src)


class TestCtrl(unittest.TestCase):
    """Network access control over devices on your own AP."""

    def setUp(self):
        self.ck = load()

    def test_mac_validation(self):
        self.assertTrue(self.ck._ctrl_valid_mac("aa:bb:cc:dd:ee:ff"))
        self.assertTrue(self.ck._ctrl_valid_mac("AA-BB-CC-DD-EE-FF"))
        self.assertFalse(self.ck._ctrl_valid_mac("aa:bb:cc:dd:ee"))
        self.assertFalse(self.ck._ctrl_valid_mac("zz:bb:cc:dd:ee:ff"))
        self.assertFalse(self.ck._ctrl_valid_mac(""))

    def test_vendor_lookup(self):
        self.assertEqual(self.ck._ctrl_vendor("78:1f:db:11:22:33"), "Samsung")
        self.assertEqual(self.ck._ctrl_vendor("f0:18:98:aa:bb:cc"), "Apple")
        self.assertEqual(self.ck._ctrl_vendor("00:00:00:00:00:00"), "")

    def test_rules_roundtrip(self):
        rules = {"blocked": ["aa:bb:cc:dd:ee:ff"], "quota_kbps": {"aa:bb:cc:dd:ee:ff": 128},
                 "isolated": []}
        path = os.path.join(os.path.dirname(TOOL), ".test_acl.json")
        try:
            with open(path, "w") as f:
                json.dump(rules, f)
            data = json.load(open(path))
            self.assertIn("aa:bb:cc:dd:ee:ff", data["blocked"])
            self.assertEqual(data["quota_kbps"]["aa:bb:cc:dd:ee:ff"], 128)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_roster_collects_something(self):
        # must not raise even with no network
        devices = self.ck._ctrl_collect("")
        self.assertIsInstance(devices, dict)

    def test_ctrl_does_not_reach_beyond_the_router(self):
        """The CTRL modules must never shell out to anything that touches a
        client device (no adb, no push, no install)."""
        src = open(TOOL, "r", encoding="utf-8", errors="replace").read()
        body = src[src.index("def t_ctrl("):src.index("def t_captive(")]
        for forbidden in ("adb ", "pm install", "push ", "shell("):
            self.assertNotIn(forbidden, body)


class TestTouchUI(unittest.TestCase):
    """Tap support and the phone-friendly tab picker."""

    def setUp(self):
        self.ck = load()

    def test_tab_picker_key_is_free(self):
        # ^P opens the picker and must not collide with another binding
        src = open(TOOL, "r", encoding="utf-8", errors="replace").read()
        self.assertIn("if ch == 16:            # ^P - phone friendly tab picker", src)

    def test_mouse_is_enabled(self):
        src = open(TOOL, "r", encoding="utf-8", errors="replace").read()
        self.assertIn("curses.mousemask(", src)

    def test_tap_routing_exists(self):
        self.assertTrue(callable(self.ck.App._tap))
        self.assertTrue(callable(self.ck.App._handle_mouse))

    def test_every_category_has_a_tab(self):
        for t in self.ck.TOOLS:
            self.assertIn(t["cat"], self.ck.CAT_ORDER)

    def test_ctrl_tab_present(self):
        self.assertIn("CTRL", self.ck.CAT_ORDER)
        self.assertIn("ctrl", self.ck.TOOL_BY_KEY)
        self.assertIn("captive", self.ck.TOOL_BY_KEY)

    def test_home_resolution_survives_su(self):
        # su resets HOME to / - CYBERKIT_HOME has to win when present
        old = os.environ.get("CYBERKIT_HOME")
        os.environ["CYBERKIT_HOME"] = "/tmp"
        try:
            self.assertEqual(self.ck._resolve_home(), "/tmp")
        finally:
            if old is None:
                os.environ.pop("CYBERKIT_HOME", None)
            else:
                os.environ["CYBERKIT_HOME"] = old


class TestBundle(unittest.TestCase):
    def setUp(self):
        self.ck = load()

    def test_bundle_manifest_absent_for_plain_file(self):
        self.assertIsNone(self.ck._bundle_manifest(TOOL))

    def test_bundle_state_for_plain_file(self):
        state = self.ck._bundle_state()
        self.assertFalse(state["bundled"])

    def test_bundle_source_roundtrip(self):
        # for a plain toolkit file the source must be returned unchanged
        src = open(TOOL, "r", encoding="utf-8", errors="replace").read()
        self.assertEqual(self.ck._bundle_source(TOOL), src)

    def test_bundle_separator_marker_present(self):
        src = open(TOOL, "r", encoding="utf-8", errors="replace").read()
        self.assertIn(self.ck._BUNDLE_SEP, src)

    def test_bundle_bootstrap_is_a_literal_not_executed(self):
        # the bootstrap text must live inside a string assignment, never run
        # at import time in the plain toolkit
        src = open(TOOL, "r", encoding="utf-8", errors="replace").read()
        self.assertIn('_BUNDLE_BOOT = _BUNDLE_BOOT_START + """', src)
        self.assertIn('_ck_bundle_extract()\n""" + _BUNDLE_BOOT_END', src)


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, TOOL] + list(args),
                              capture_output=True, text=True, timeout=120)

    def test_list(self):
        r = self.run_cli("--list")
        self.assertEqual(r.returncode, 0)
        self.assertIn("modules", r.stdout)

    def test_list_single_tab(self):
        r = self.run_cli("--list", "LAB")
        self.assertEqual(r.returncode, 0)
        self.assertIn("scriptscan", r.stdout)

    def test_list_unknown_tab(self):
        r = self.run_cli("--list", "NOPE")
        self.assertEqual(r.returncode, 2)

    def test_help(self):
        r = self.run_cli("help", "portscan")
        self.assertEqual(r.returncode, 0)
        self.assertIn("inputs", r.stdout)

    def test_help_unknown(self):
        r = self.run_cli("help", "nope")
        self.assertEqual(r.returncode, 2)

    def test_compiles(self):
        r = subprocess.run([sys.executable, "-m", "py_compile", TOOL],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
