import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("shirudo_seed", ROOT / "seed-bpf-maps.py")
SEED = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SEED)


class PolicyFailClosedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_policy = SEED.POLICY_FILE
        self.old_last_good = SEED.LAST_GOOD_POLICY_FILE
        SEED.POLICY_FILE = str(Path(self.temp.name) / "policy.json")
        SEED.LAST_GOOD_POLICY_FILE = SEED.POLICY_FILE + ".last_good"

    def tearDown(self):
        SEED.POLICY_FILE = self.old_policy
        SEED.LAST_GOOD_POLICY_FILE = self.old_last_good
        self.temp.cleanup()

    def test_runtime_missing_policy_fails_and_bootstrap_is_explicitly_locked(self):
        with self.assertRaisesRegex(ValueError, "refusing to change BPF maps"):
            SEED.load_policy()
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AVELIX_BOOTSTRAP_AUTO_UNLOCK_PORTS", None)
            policy = SEED.load_policy(bootstrap=True)
        self.assertFalse(policy["filterConfig"]["autoUnlockPorts"])

    def test_malformed_primary_uses_only_valid_last_good(self):
        Path(SEED.POLICY_FILE).write_text("{truncated", encoding="utf-8")
        good = {"portRules": [], "filterConfig": {"autoUnlockPorts": False, "trustedIps": []}}
        Path(SEED.LAST_GOOD_POLICY_FILE).write_text(json.dumps(good), encoding="utf-8")
        self.assertEqual(SEED.load_policy(), good)

    def test_invalid_policy_and_invalid_last_good_abort(self):
        Path(SEED.POLICY_FILE).write_text("{}", encoding="utf-8")
        Path(SEED.LAST_GOOD_POLICY_FILE).write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "policy.json.last_good is invalid"):
            SEED.load_policy(bootstrap=True)

    def test_auto_unlock_false_does_not_add_all_listening_ports(self):
        policy = {"portRules": [], "filterConfig": {"autoUnlockPorts": False}}
        with patch.object(SEED, "detect_ssh_ports", return_value={2222}), patch.object(
            SEED, "detect_listening_ports", return_value=[(25565, 6), (19132, 17)]
        ):
            ports, _ = SEED.collect_target_ports({"AVELIX_TARGET_PORT": "443", "AVELIX_SHIELD_TYPE": "API"}, policy)
        self.assertIn((2222, 6), ports)
        self.assertNotIn((25565, 6), ports)
        self.assertNotIn((19132, 17), ports)

    def test_trusted_ips_are_rate_scoped_and_hub_dns_is_not_added(self):
        with patch.object(SEED, "detect_admin_ips", return_value=set()):
            entries = SEED.collect_trusted_cidrs(
                {"AVELIX_HUB_URL": "https://203.0.113.5"},
                {"filterConfig": {"trustedIps": ["198.51.100.0/24"]}},
            )
        self.assertEqual(entries, [(24, "198.51.100.0")])
        source = (ROOT / "xdp_ddos.bpf.c").read_text(encoding="utf-8")
        self.assertIn("ALLOW_TRUSTED_RATE", source)
        self.assertIn("ALLOW_PROXY_HTTP", source)
        self.assertIn("per_ip_rate_exempt", source)


if __name__ == "__main__":
    unittest.main()
