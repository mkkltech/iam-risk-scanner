import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import unittest
from escalation_rules import check_escalation


class TestSingleFindings(unittest.TestCase):
    def test_new_single_permission_flagged(self):
        findings = check_escalation(["iam:CreateUser"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["display"], "iam:CreateUser")
        self.assertEqual(findings[0]["risk"], "HIGH")
        self.assertTrue(findings[0]["new"])

    def test_preexisting_single_permission_flagged(self):
        findings = check_escalation(
            added_actions=[],
            before_actions={"iam:CreateUser"}
        )
        self.assertEqual(len(findings), 1)
        self.assertFalse(findings[0]["new"])
        self.assertEqual(findings[0]["display"], "iam:CreateUser")

    def test_removed_permission_not_flagged(self):
        # iam:CreateUser was in base but removed in head — should not appear
        findings = check_escalation(
            added_actions=[],
            before_actions={"iam:CreateUser"},
            removed_actions={"iam:CreateUser"}
        )
        self.assertEqual(findings, [])

    def test_benign_permission_not_flagged(self):
        findings = check_escalation(["s3:GetObject"])
        self.assertEqual(findings, [])

    def test_mitre_id_present(self):
        findings = check_escalation(["iam:CreateAccessKey"])
        self.assertEqual(findings[0]["mitre"], "T1098.001")

    def test_source_present(self):
        findings = check_escalation(["iam:CreatePolicyVersion"])
        self.assertEqual(findings[0]["source"], "Rhino Security Labs")

    def test_case_insensitive_input(self):
        findings = check_escalation(["IAM:CREATEUSER"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["display"], "iam:CreateUser")

    def test_files_attached_to_new_finding(self):
        smap = {"iam:createuser": ["infra/main.tf"]}
        findings = check_escalation(["iam:CreateUser"], sources_map=smap)
        self.assertEqual(findings[0]["files"], ["infra/main.tf"])

    def test_files_attached_to_preexisting_finding(self):
        bmap = {"iam:createuser": ["modules/iam.tf"]}
        findings = check_escalation(
            added_actions=[],
            before_actions={"iam:CreateUser"},
            before_sources_map=bmap
        )
        self.assertEqual(findings[0]["files"], ["modules/iam.tf"])

    def test_no_files_when_maps_empty(self):
        findings = check_escalation(["iam:CreateUser"])
        self.assertEqual(findings[0]["files"], [])


class TestPassRoleCondition(unittest.TestCase):
    def test_passrole_no_condition_is_high(self):
        findings = check_escalation(["iam:PassRole"])
        passrole_findings = [f for f in findings if f["action"] == "iam:passrole" and f["type"] == "single"]
        self.assertTrue(any(f["risk"] == "HIGH" for f in passrole_findings))

    def test_passrole_with_passed_to_service_condition_downgraded(self):
        cond = {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
        findings = check_escalation(
            ["iam:PassRole"],
            conditions_map={"iam:passrole": [cond]}
        )
        passrole_findings = [f for f in findings if f["action"] == "iam:passrole" and f["type"] == "single"]
        self.assertTrue(any(f["risk"] == "MEDIUM" for f in passrole_findings))

    def test_passrole_terraform_condition_shape_downgraded(self):
        # Terraform HCL2 condition shape
        cond = {"test": "StringEquals", "variable": "iam:PassedToService", "values": ["lambda.amazonaws.com"]}
        findings = check_escalation(
            ["iam:PassRole"],
            conditions_map={"iam:passrole": [cond]}
        )
        passrole_findings = [f for f in findings if f["action"] == "iam:passrole" and f["type"] == "single"]
        self.assertTrue(any(f["risk"] == "MEDIUM" for f in passrole_findings))

    def test_preexisting_passrole_condition_still_applies(self):
        cond = {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
        # pre-existing action conditions must be passed via before_conditions_map,
        # not conditions_map (which is reserved for newly added actions only)
        findings = check_escalation(
            added_actions=[],
            before_actions={"iam:PassRole"},
            before_conditions_map={"iam:passrole": [cond]}
        )
        passrole_findings = [f for f in findings if f["action"] == "iam:passrole" and f["type"] == "single"]
        self.assertTrue(any(f["risk"] == "MEDIUM" for f in passrole_findings))


class TestComboFindings(unittest.TestCase):
    def test_combo_fires_when_both_actions_new(self):
        findings = check_escalation(["iam:PassRole", "lambda:CreateFunction"])
        combo_findings = [f for f in findings if f["type"] == "combo"]
        actions = combo_findings[0]["action"] if combo_findings else ""
        self.assertTrue(any("lambda:createfunction" in f["action"] and "iam:passrole" in f["action"] for f in combo_findings))

    def test_combo_fires_when_one_preexisting(self):
        # iam:PassRole pre-existed, lambda:CreateFunction is newly added
        findings = check_escalation(
            added_actions=["lambda:CreateFunction"],
            before_actions={"iam:PassRole"}
        )
        combo_findings = [f for f in findings if f["type"] == "combo"]
        self.assertTrue(len(combo_findings) >= 1)
        self.assertTrue(any("lambda:createfunction" in f["action"] for f in combo_findings))

    def test_combo_does_not_fire_when_nothing_new(self):
        # Both actions pre-exist, nothing newly added — combo should not re-fire
        findings = check_escalation(
            added_actions=[],
            before_actions={"iam:PassRole", "lambda:CreateFunction"}
        )
        combo_findings = [f for f in findings if f["type"] == "combo"]
        self.assertEqual(combo_findings, [])

    def test_combo_does_not_fire_when_action_removed(self):
        # lambda:CreateFunction was removed — combo should not fire
        findings = check_escalation(
            added_actions=["iam:PassRole"],
            before_actions={"lambda:CreateFunction"},
            removed_actions={"lambda:CreateFunction"}
        )
        combo_findings = [f for f in findings if f["type"] == "combo"]
        self.assertEqual(combo_findings, [])

    def test_combo_suppresses_constituent_single_findings(self):
        # When combo fires, iam:passrole and lambda:createfunction should not appear as separate singles
        findings = check_escalation(["iam:PassRole", "lambda:CreateFunction"])
        single_actions = {f["action"] for f in findings if f["type"] == "single"}
        self.assertNotIn("iam:passrole", single_actions)
        self.assertNotIn("lambda:createfunction", single_actions)

    def test_combo_files_from_both_maps(self):
        # PassRole pre-existed in one file, Lambda added in another
        smap = {"lambda:createfunction": ["infra/lambda.tf"]}
        bmap = {"iam:passrole": ["infra/roles.tf"]}
        findings = check_escalation(
            added_actions=["lambda:CreateFunction"],
            before_actions={"iam:PassRole"},
            sources_map=smap,
            before_sources_map=bmap
        )
        combo = next(f for f in findings if f["type"] == "combo")
        self.assertIn("infra/lambda.tf", combo["files"])
        self.assertIn("infra/roles.tf", combo["files"])

    def test_combo_files_deduplicated(self):
        # Both actions in same file — should not duplicate the file path
        smap = {"iam:passrole": ["infra/main.tf"], "lambda:createfunction": ["infra/main.tf"]}
        findings = check_escalation(
            ["iam:PassRole", "lambda:CreateFunction"],
            sources_map=smap
        )
        combo = next(f for f in findings if f["type"] == "combo")
        self.assertEqual(combo["files"].count("infra/main.tf"), 1)

    def test_combo_mitre_and_source(self):
        findings = check_escalation(["iam:PassRole", "lambda:CreateFunction"])
        combo = next(f for f in findings if f["type"] == "combo")
        self.assertEqual(combo["mitre"], "T1548")
        self.assertEqual(combo["source"], "Rhino Security Labs")

    def test_ec2_passrole_combo(self):
        findings = check_escalation(["iam:PassRole", "ec2:RunInstances"])
        combo_findings = [f for f in findings if f["type"] == "combo"]
        self.assertTrue(any("ec2:runinstances" in f["action"] for f in combo_findings))

    def test_glue_passrole_combo(self):
        findings = check_escalation(["iam:PassRole", "glue:CreateJob"])
        combo_findings = [f for f in findings if f["type"] == "combo"]
        self.assertTrue(any("glue:createjob" in f["action"] for f in combo_findings))


class TestWildcardFindings(unittest.TestCase):
    def test_service_wildcard_flagged(self):
        findings = check_escalation(["iam:*"])
        wildcard = next((f for f in findings if f["display"] == "iam:*"), None)
        self.assertIsNotNone(wildcard)
        self.assertEqual(wildcard["risk"], "HIGH")

    def test_wildcard_finding_is_new(self):
        findings = check_escalation(["iam:*"])
        wildcard = next(f for f in findings if f["display"] == "iam:*")
        self.assertTrue(wildcard["new"])

    def test_service_wildcard_suppresses_individual_singles(self):
        # iam:* fires a service-wildcard finding; individual iam:passrole etc. should NOT also fire
        findings = check_escalation(["iam:*"])
        single_actions = {f["action"] for f in findings if f["type"] == "single"}
        self.assertNotIn("iam:passrole", single_actions)
        self.assertNotIn("iam:createuser", single_actions)


class TestPartialWildcardFindings(unittest.TestCase):
    def test_partial_wildcard_matches_escalation_path(self):
        # iam:Create* should match iam:createuser in ESCALATION_PATHS
        findings = check_escalation(["iam:Create*"])
        single_actions = {f["action"] for f in findings if f["type"] == "single"}
        self.assertIn("iam:createuser", single_actions)

    def test_partial_wildcard_matches_multiple_paths(self):
        # iam:Create* matches createuser, createrole, createpolicyversion, etc.
        findings = check_escalation(["iam:Create*"])
        single_actions = {f["action"] for f in findings if f["type"] == "single"}
        self.assertGreater(len(single_actions), 1)

    def test_partial_wildcard_satisfies_combo(self):
        # iam:Pass* satisfies iam:passrole in a combo rule with lambda:CreateFunction
        findings = check_escalation(["iam:Pass*", "lambda:CreateFunction"])
        combo_findings = [f for f in findings if f["type"] == "combo"]
        self.assertGreaterEqual(len(combo_findings), 1)

    def test_partial_wildcard_combo_suppresses_single(self):
        # When combo fires via iam:Pass*, iam:passrole should not also appear as a single
        findings = check_escalation(["iam:Pass*", "lambda:CreateFunction"])
        single_actions = {f["action"] for f in findings if f["type"] == "single"}
        self.assertNotIn("iam:passrole", single_actions)

    def test_partial_wildcard_is_marked_new(self):
        findings = check_escalation(["iam:Create*"])
        createuser = next(f for f in findings if f["action"] == "iam:createuser")
        self.assertTrue(createuser["new"])

    def test_non_matching_partial_wildcard_not_flagged(self):
        # s3:Get* should not match any escalation path
        findings = check_escalation(["s3:Get*"])
        self.assertEqual(findings, [])


class TestNoFindings(unittest.TestCase):
    def test_empty_added_and_before(self):
        findings = check_escalation([])
        self.assertEqual(findings, [])

    def test_safe_permissions_only(self):
        findings = check_escalation(["s3:GetObject", "s3:PutObject", "cloudwatch:GetMetricData"])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
