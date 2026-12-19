import csv
from pathlib import Path
import runpy
import shutil
import unittest
from unittest.mock import patch


class ExposureTests(unittest.TestCase):
    def test_catalog_and_assessment(self):
        with Path("detections/exposure.tsv").open() as catalog:
            rows = {row["cve"]: row for row in csv.DictReader(catalog, delimiter="\t")}
        self.assertEqual(len(rows), 15)
        self.assertEqual({row["evidence_date"][5:7] for row in rows.values()}, {"10", "11", "12"})
        assess = runpy.run_path("tools/kernox-exposure")["assess"]
        php = rows["CVE-2026-129291"]
        self.assertEqual(php["fixed_version"], "8.5.4-0ubuntu1.8")
        self.assertEqual(assess(php, "24.04", None), "unsupported_release")
        self.assertEqual(assess(php, "26.04", None), "no_matching_installed_package_evidence")
        self.assertEqual(assess(php, "26.04", ("custom-php", "8.5.4-0ubuntu1.8")),
                         "unknown_package_origin")
        qemu = rows["CVE-2026-50626"]
        self.assertEqual(assess(qemu, "26.04", ("qemu", "1:10.2.1+ds-1ubuntu1")),
                         "vendor_evaluation_pending")
        with patch("subprocess.run") as compare:
            compare.return_value.returncode = 0
            self.assertEqual(assess(php, "26.04", ("php8.5", "8.5.4-0ubuntu1.7")),
                             "below_vendor_fix")
            self.assertEqual(compare.call_args.args[0], [
                "/usr/bin/dpkg", "--compare-versions", "8.5.4-0ubuntu1.7", "lt", "8.5.4-0ubuntu1.8"])
            compare.return_value.returncode = 1
            self.assertEqual(assess(php, "26.04", ("php8.5", "8.5.4-0ubuntu1.8")),
                             "at_or_above_vendor_fix")
            compare.return_value.returncode = 2
            self.assertEqual(assess(php, "26.04", ("php8.5", "invalidubuntu")),
                             "unknown_version")
        if shutil.which("dpkg"):
            self.assertEqual(assess(php, "26.04", ("php8.5", "8.5.4-0ubuntu1.7")),
                             "below_vendor_fix")
            self.assertEqual(assess(php, "26.04", ("php8.5", "8.5.4-0ubuntu1.8")),
                             "at_or_above_vendor_fix")


if __name__ == "__main__":
    unittest.main()
