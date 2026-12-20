import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("notice", Path(__file__).with_name("upgrade-notice.py"))
notice = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notice)


class UpgradeNoticeTest(unittest.TestCase):
    def test_installed_ca_uses_running_mounts(self):
        container = {
            "Config": {"Env": ["SCRO_PROXY_DATA_DIR=/state"]},
            "Mounts": [
                {"Destination": "/state", "Source": "/var/lib/docker/volumes/installed/_data"},
                {"Destination": "/state/ca.pem", "Source": "/var/scro/installed-ca.pem"},
            ],
        }
        self.assertEqual(notice.ca_mount(container), [
            Path("/var/scro/installed-ca.pem"),
            Path("/var/lib/docker/volumes/installed/_data/ca.key"),
        ])

    def test_redirect_candidates_must_belong_to_the_installed_port(self):
        def dnat(port, destination):
            return ["-p", "tcp", "-m", "tcp", "--dport", port, "-j", "DNAT", "--to-destination", destination]

        installed = {"private": {"4": "172.30.0.3"}, "bindings": ["0.0.0.0"]}
        old = dnat("8080", "172.30.0.3:8080")
        with patch.object(notice, "rules", return_value=[
            dnat("8080", "172.30.0.4:8080"), old, dnat("18080", "172.30.0.3:8080"),
        ]):
            self.assertEqual(notice.docker_dnat(installed, 4), [(2, old)])
            with self.assertRaisesRegex(RuntimeError, "Docker rules differ"):
                notice.docker_dnat({**installed, "bindings": ["192.0.2.10"]}, 4)

    def test_backend_specific_user_policy_blocks_the_notice(self):
        accept = ["-d", "172.30.0.3/32", "-p", "tcp", "--dport", "8080", "-j", "ACCEPT"]
        chains = {
            "FORWARD": [["-j", "DOCKER-USER"], ["-j", "DOCKER"]],
            "DOCKER-USER": [["-s", "192.0.2.0/24", "-d", "172.30.0.3/32", "-j", "DROP"]],
            "DOCKER": [accept],
        }
        with patch.object(notice, "chain_rules", side_effect=lambda _, table: chains if table == "filter" else {}):
            with self.assertRaisesRegex(RuntimeError, "DOCKER-USER matches the proxy backend address"):
                notice.check_forwarding(4, "172.30.0.3", "172.30.0.4", accept)
            chains["DOCKER-USER"] = [["-s", "192.0.2.0/24", "-m", "conntrack",
                                     "--ctorigdst", "198.51.100.1", "-j", "DROP"]]
            baseline = notice.check_forwarding(4, "172.30.0.3", "172.30.0.4", accept)
            late_deny = ["-i", "wan0", "-p", "tcp", "--dport", "8080", "-j", "DROP"]
            chains["DOCKER"].insert(0, late_deny)
            self.assertEqual(notice.check_forwarding(4, "172.30.0.3", "172.30.0.4", accept)["filter/DOCKER"],
                             [late_deny, None])
            chains["DOCKER"].remove(late_deny)
            guard = ["-d", "172.30.0.4/32", "!", "-i", "tailscale0", "-m", "comment",
                     "--comment", "fixture-tag", "-j", "DROP"]
            chains["FORWARD"].insert(0, guard)
            self.assertEqual(notice.check_forwarding(4, "172.30.0.3", "172.30.0.4", accept, "fixture-tag"),
                             baseline)
            chains["DOCKER-USER"] = [["-m", "connmark", "--mark", "0x0/0x8000ffff", "-j", "DROP"]]
            with self.assertRaisesRegex(RuntimeError, "cannot preserve"):
                notice.check_forwarding(4, "172.30.0.3", "172.30.0.4", accept, "fixture-tag")

    def test_rearm_inserts_ahead_of_the_recreated_dnat(self):
        match = ["-p", "tcp", "--dport", "8080"]
        jump = match + ["-m", "mark", "!", "--mark", "0x80000031", "-j", notice.ROUTE]
        restored = match + ["-j", "DNAT", "--to-destination", "172.30.0.5:8080"]
        state = {"families": [4], "redirects": [{"family": 4, "match": match, "jump": jump}]}
        with (
            patch.object(notice, "docker_dnat", return_value=[(1, restored)]),
            patch.object(notice, "rules", side_effect=[[restored, jump], [jump, restored]]),
            patch.object(notice, "replace_rules") as replace,
        ):
            self.assertTrue(notice.install_redirects(state, {}))
            replace.assert_called_once_with(4, "nat", [
                ["-D", "DOCKER", *jump], ["-I", "DOCKER", "1", *jump],
            ])

    def test_stopped_resume_preserves_the_saved_duplicate_anchor_occurrence(self):
        deny = ["-i", "tailscale0", "-p", "tcp", "--dport", "8080", "-j", "DROP"]
        allow = ["-d", "172.30.0.4/32", "-p", "tcp", "--dport", "8080", "-j", "ACCEPT"]
        state = {
            "families": [4], "ingress": {"4": []}, "mark": 31,
            "private": {"4": "172.30.0.3"}, "notice": {"4": "172.30.0.4"},
            "policy": {"4": {"filter/DOCKER": [deny, None, deny]}},
        }
        with (
            patch.object(notice, "prerouting", return_value=[]),
            patch.object(notice, "check_forwarding", return_value={"filter/DOCKER": [deny, deny]}),
            patch.object(notice, "notice_filter", return_value=[allow]),
            patch.object(notice, "rules", side_effect=[[], [deny, deny], [deny, allow, deny]]),
            patch.object(notice, "replace_rules") as replace,
        ):
            notice.install_forwarding(state, None)
            replace.assert_called_once_with(4, "filter", [["-I", "DOCKER", "2", *allow]])

    def test_rearm_keeps_the_original_match_when_a_live_selector_changes(self):
        match = ["-p", "tcp", "--dport", "8080"]
        jump = match + ["-m", "mark", "!", "--mark", "0x80000031", "-j", notice.ROUTE]
        changed = ["!", "-i", "wan0", *match, "-j", "DNAT", "--to-destination", "172.30.0.5:8080"]
        state = {"families": [4], "redirects": [{"family": 4, "match": match, "jump": jump}]}
        with (
            patch.object(notice, "docker_dnat", return_value=[(1, changed)]),
            patch.object(notice, "place_rule") as place,
        ):
            self.assertFalse(notice.install_redirects(state, {}))
            place.assert_called_once_with(4, "nat", jump, changed)
        with patch.object(notice, "rules", return_value=[changed]):
            with self.assertRaisesRegex(RuntimeError, "has a live DNAT"):
                notice.install_redirects(state)

    def test_resume_reconciles_an_incomplete_start(self):
        with TemporaryDirectory() as scratch:
            state_dir = Path(scratch) / "notice"
            state_dir.mkdir()
            with patch.object(notice, "STATE", state_dir):
                notice.resume()
                self.assertFalse(state_dir.exists())
                state_dir.mkdir()
                state = {"active": False, "redirects": [{"family": 4}]}
                (state_dir / "state.json").write_text(json.dumps(state))
                with patch.object(notice, "clean") as clean:
                    notice.resume()
                    clean.assert_called_once_with(state)

    def test_partial_restoration_failure_puts_all_redirects_back(self):
        with TemporaryDirectory() as scratch:
            state_dir = Path(scratch)
            state = {
                "active": True, "bindings": ["0.0.0.0", "::"], "mode": "public",
                "probes": ["192.0.2.10", "2001:db8::10"], "families": [4, 6],
                "plain": True, "mark": 31, "restored": False, "network": "fixture-bridge",
                "notice": {"4": "172.30.0.3", "6": "2001:db8:2::3"},
                "ingress": {"4": [], "6": []},
                "policy": {"4": {}, "6": {}},
                "allow": {"4": ["-d", "172.30.0.3/32", "-j", "ACCEPT"], "6": ["-d", "2001:db8:2::3/128", "-j", "ACCEPT"]},
            }
            (state_dir / "state.json").write_text(json.dumps(state))
            (state_dir / "installed-ca.pem").write_text("test authority")

            with (
                patch.object(notice, "STATE", state_dir),
                patch.object(notice, "inspect"),
                patch.object(notice, "snapshot", return_value={**state, "private": {"4": "172.30.0.4", "6": "2001:db8:2::4"}}),
                patch.object(notice, "docker_dnat"),
                patch.object(notice, "docker_accept", return_value=["-d", "172.30.0.4/32", "-j", "ACCEPT"]),
                patch.object(notice, "prerouting", return_value=[]),
                patch.object(notice, "check_forwarding", return_value={}),
                patch.object(notice, "notice_filter", return_value=[["-j", "ACCEPT"]]),
                patch.object(notice, "installed_ca", return_value="test authority"),
                patch.object(notice, "rules", return_value=[]),
                patch.object(notice, "place_rule"),
                patch.object(notice, "check_normal") as check,
                patch.object(notice, "remove_redirects", side_effect=RuntimeError("IPv6 route removal failed")),
                patch.object(notice, "install_redirects", return_value=True) as rearm,
                patch.object(notice, "check_notice") as verify,
                patch.object(notice, "clean") as clean,
            ):
                with self.assertRaisesRegex(RuntimeError, "IPv6 route removal failed"):
                    notice.finish("fixture-proxy")
                check.assert_called_once_with(state, state_dir / "installed-ca.pem", state["probes"], mark=31)
                installed = {**state, "private": {"4": "172.30.0.4", "6": "2001:db8:2::4"}}
                self.assertEqual([call.args for call in rearm.call_args_list], [(state, installed), (state, installed)])
                self.assertEqual([call.args[1] for call in verify.call_args_list], state["probes"])
                clean.assert_not_called()
                self.assertEqual(json.loads((state_dir / "state.json").read_text()), state)


if __name__ == "__main__":
    unittest.main()
