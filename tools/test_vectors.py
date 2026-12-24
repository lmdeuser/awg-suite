"""T29 negative checks for missing evidence and inflated coverage."""
import copy
import unittest
from unittest.mock import patch

import vectors


class VectorCheck(unittest.TestCase):
    def setUp(self):
        self.case = dict(id="a", references=["laptop"], uid=1, qname="", addrs=["192.0.2.1"],
                         state={"port": 443, "proto": "tcp", "tunnel_active": True},
                         expect={"rule": "default_mode_vpn", "direction": "vpn"})

    def test_require_provenance_direction_and_address(self):
        for path in [("references",), ("expect", "direction"), ("addrs",)]:
            case = copy.deepcopy(self.case)
            node = case
            for key in path[:-1]:
                node = node[key]
            del node[path[-1]]
            with self.subTest(path=path), self.assertRaises(ValueError):
                vectors.validate(case)

    def test_no_fake_domain_or_horizon_coverage(self):
        self.assertEqual(vectors.coverage(self.case), (False, False))
        self.case["qname"] = "unused.example.org"
        self.case["state"]["trusted_horizon"] = False
        self.assertEqual(vectors.coverage(self.case), (False, False))

    def test_bad_verdict_and_missing_quarantine_reason(self):
        self.case["expect"]["direction"] = "bogus"
        with self.assertRaises(ValueError):
            vectors.validate(self.case)
        self.case["expect"]["direction"] = "vpn"
        self.case["quarantine"] = True
        with self.assertRaises(ValueError):
            vectors.validate(self.case)

    def test_replay_never_accepts_stale_device(self):
        with patch.object(vectors, "cmd_check", return_value=0), patch.object(
            vectors, "device_replay", return_value="stale"
        ):
            self.assertEqual(vectors.main(["vectors.py", "replay", "--gate"]), 1)


if __name__ == "__main__":
    unittest.main()
