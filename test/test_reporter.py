import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import unittest
from reporter import generate_report, get_overall_risk, _mitre_link, _short_path


class TestShortPath(unittest.TestCase):
    def test_two_levels(self):
        self.assertEqual(_short_path("infra/main.tf"), "infra/main.tf")

    def test_deep_path(self):
        self.assertEqual(_short_path("a/b/c/d/main.tf"), "d/main.tf")

    def test_filename_only(self):
        self.assertEqual(_short_path("main.tf"), "main.tf")

    def test_backslash_converted(self):
        self.assertEqual(_short_path("infra\\modules\\main.tf"), "modules/main.tf")

    def test_empty_string(self):
        # Should not raise; returns the last segment
        result = _short_path("")
        self.assertIsInstance(result, str)


class TestMitreLink(unittest.TestCase):
    def test_simple_technique(self):
        link = _mitre_link("T1548")
        self.assertIn("T1548", link)
        self.assertIn("https://attack.mitre.org/techniques/T1548/", link)

    def test_subtechnique(self):
        link = _mitre_link("T1098.001")
        self.assertIn("T1098.001", link)
        self.assertIn("https://attack.mitre.org/techniques/T1098/001/", link)

    def test_returns_markdown_link(self):
        link = _mitre_link("T1484")
        self.assertTrue(link.startswith("["))
        self.assertIn("](", link)


class TestGetOverallRisk(unittest.TestCase):
    def test_high_wins_over_medium(self):
        findings = [{"risk": "MEDIUM"}, {"risk": "HIGH"}, {"risk": "LOW"}]
        self.assertEqual(get_overall_risk(findings), "HIGH")

    def test_medium_without_high(self):
        findings = [{"risk": "MEDIUM"}, {"risk": "LOW"}]
        self.assertEqual(get_overall_risk(findings), "MEDIUM")

    def test_low_only(self):
        findings = [{"risk": "LOW"}]
        self.assertEqual(get_overall_risk(findings), "LOW")

    def test_no_findings(self):
        self.assertIsNone(get_overall_risk([]))


class TestGenerateReport(unittest.TestCase):
    def _make_finding(self, display, risk="HIGH", is_new=True, ftype="single",
                      description="Test desc", files=None, source=None, mitre=None):
        return {
            "action": display.lower(),
            "display": display,
            "risk": risk,
            "type": ftype,
            "new": is_new,
            "description": description,
            "files": files or [],
            "source": source,
            "mitre": mitre,
        }

    def test_report_contains_header(self):
        report = generate_report({"added": set(), "removed": set(), "before": set()}, [])
        self.assertIn("IAM Permission Change Analysis", report)

    def test_no_findings_message(self):
        report = generate_report({"added": set(), "removed": set(), "before": set()}, [])
        self.assertIn("No Privilege Escalation Risks Detected", report)

    def test_findings_table_present(self):
        findings = [self._make_finding("iam:CreateUser")]
        report = generate_report({"added": {"iam:createuser"}, "removed": set(), "before": set()}, findings)
        self.assertIn("Potential Privilege Escalation", report)
        self.assertIn("iam:CreateUser", report)

    def test_new_badge_shown(self):
        findings = [self._make_finding("iam:CreateUser", is_new=True)]
        report = generate_report({"added": {"iam:createuser"}, "removed": set(), "before": set()}, findings)
        self.assertIn("🆕", report)

    def test_preexisting_badge_shown(self):
        findings = [self._make_finding("iam:CreateUser", is_new=False)]
        report = generate_report({"added": set(), "removed": set(), "before": {"iam:createuser"}}, findings)
        self.assertIn("*(pre-existing)*", report)

    def test_file_path_shown(self):
        findings = [self._make_finding("iam:CreateUser", files=["infra/main.tf"])]
        report = generate_report({"added": {"iam:createuser"}, "removed": set(), "before": set()}, findings)
        self.assertIn("infra/main.tf", report)

    def test_file_dash_when_no_files(self):
        findings = [self._make_finding("iam:CreateUser", files=[])]
        report = generate_report({"added": {"iam:createuser"}, "removed": set(), "before": set()}, findings)
        # Should show "—" for no files
        self.assertIn("—", report)

    def test_multiple_files_joined(self):
        findings = [self._make_finding("iam:CreateUser", files=["a/b.tf", "c/d.tf"])]
        report = generate_report({"added": {"iam:createuser"}, "removed": set(), "before": set()}, findings)
        self.assertIn("b.tf", report)
        self.assertIn("d.tf", report)

    def test_rhino_source_credit(self):
        findings = [self._make_finding("iam:CreatePolicyVersion", source="Rhino Security Labs")]
        report = generate_report({"added": {"iam:createpolicyversion"}, "removed": set(), "before": set()}, findings)
        self.assertIn("Rhino Security Labs", report)

    def test_mitre_link_in_report(self):
        findings = [self._make_finding("iam:CreateAccessKey", mitre="T1098.001")]
        report = generate_report({"added": {"iam:createaccesskey"}, "removed": set(), "before": set()}, findings)
        self.assertIn("T1098.001", report)
        self.assertIn("attack.mitre.org", report)

    def test_combo_has_lightning_prefix(self):
        finding = self._make_finding(
            "iam:passrole + lambda:createfunction",
            ftype="combo",
            description="Creates Lambda with privileged role."
        )
        report = generate_report({"added": {"iam:passrole", "lambda:createfunction"}, "removed": set(), "before": set()}, [finding])
        self.assertIn("⚡", report)

    def test_high_risk_shown_before_medium(self):
        findings = [
            self._make_finding("iam:CreateUser", risk="HIGH"),
            self._make_finding("lambda:CreateFunction", risk="MEDIUM"),
        ]
        report = generate_report({"added": set(), "removed": set(), "before": set()}, findings)
        high_pos = report.index("HIGH")
        medium_pos = report.index("MEDIUM")
        self.assertLess(high_pos, medium_pos)

    def test_files_scanned_shown(self):
        report = generate_report({"added": set(), "removed": set(), "before": set()}, [], files_scanned=3)
        self.assertIn("3", report)
        self.assertIn("Files scanned", report)

    def test_added_count_shown(self):
        report = generate_report({"added": {"iam:createuser", "iam:passrole"}, "removed": set(), "before": set()}, [])
        self.assertIn("2", report)

    def test_removed_count_shown(self):
        report = generate_report({"added": set(), "removed": {"iam:createuser"}, "before": set()}, [])
        self.assertIn("1", report)

    def test_powered_by_footer(self):
        report = generate_report({"added": set(), "removed": set(), "before": set()}, [])
        self.assertIn("IAM Risk Scanner", report)


if __name__ == "__main__":
    unittest.main()
