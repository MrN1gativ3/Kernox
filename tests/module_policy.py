import runpy
import unittest
from pathlib import Path


check_running = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/kernox-module-policy"))[
    "check_running"
]


class BootPolicyTest(unittest.TestCase):
    CONFIG = "CONFIG_INET_ESP=m\nCONFIG_INET6_ESP=m\nCONFIG_AF_RXRPC=m\n"

    def test_separate_and_combined_policies(self):
        check_running({"esp4", "esp6"}, "quiet module_blacklist=esp4,esp6", self.CONFIG, {"rxrpc"})
        check_running({"rxrpc"}, "quiet module_blacklist=rxrpc", self.CONFIG, {"esp6"})
        check_running({"esp4", "esp6", "rxrpc"}, "module_blacklist=esp4,esp6,rxrpc", self.CONFIG, set())

    def test_rejects_missing_or_ambiguous_boot_state(self):
        for cmdline, config, loaded in (
            ("module_blacklist=esp4", self.CONFIG, set()),
            ("module_blacklist=esp4,esp6 module_blacklist=esp4", self.CONFIG, set()),
            ("module_blacklist=esp4,esp6 module-blacklist=esp4", self.CONFIG, set()),
            ("module_blacklist", self.CONFIG, set()),
            ("quiet -- module_blacklist=esp4,esp6", self.CONFIG, set()),
            ('quiet "--" module_blacklist=esp4,esp6', self.CONFIG, set()),
            ('unrelated="test module_blacklist=esp4,esp6 text"', self.CONFIG, set()),
            ("'module_blacklist=esp4,esp6'", self.CONFIG, set()),
            ("module_blacklist=esp4,esp6", self.CONFIG.replace("ESP=m", "ESP=y"), set()),
            ("module_blacklist=esp4,esp6", self.CONFIG, {"esp6"}),
        ):
            with self.subTest(cmdline=cmdline, config=config, loaded=loaded), self.assertRaises(ValueError):
                check_running({"esp4", "esp6"}, cmdline, config, loaded)


if __name__ == "__main__":
    unittest.main()
