import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import unittest
from differ import diff_statements, extract_actions_from_statements, normalize_actions

def _stmt(actions, effect="Allow", conditions=None):
    """Build a normalized statement dict matching the schema both parsers now produce."""
    stmt_dict = {"effect": effect, "actions": actions if isinstance(actions, list) else [actions]}
    if conditions:
        stmt_dict["conditions"] = conditions
    return stmt_dict


class TestNormalizeActions(unittest.TestCase):
    def test_string_becomes_list(self):
        self.assertEqual(normalize_actions("iam:PassRole"), {"iam:passrole"})

    def test_list_lowercased(self):
        self.assertEqual(normalize_actions(["IAM:PassRole", "S3:GetObject"]), {"iam:passrole", "s3:getobject"})

    def test_empty_strings_filtered(self):
        self.assertEqual(normalize_actions(["iam:PassRole", ""]), {"iam:passrole"})

    def test_non_string_items_ignored(self):
        # dicts and ints from malformed templates should not raise
        self.assertEqual(normalize_actions(["iam:PassRole", {"Ref": "Role"}, 123, None]), {"iam:passrole"})


class TestExtractActions(unittest.TestCase):
    def test_allow_actions_extracted(self):
        stmts = [_stmt(["iam:PassRole", "s3:GetObject"])]
        actions, _ = extract_actions_from_statements(stmts)
        self.assertIn("iam:passrole", actions)
        self.assertIn("s3:getobject", actions)

    def test_deny_effect_skipped(self):
        stmts = [_stmt(["iam:PassRole"], effect="Deny")]
        actions, _ = extract_actions_from_statements(stmts)
        self.assertEqual(actions, set())

    def test_conditions_captured(self):
        cond = {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
        stmts = [_stmt(["iam:PassRole"], conditions=cond)]
        _, cmap = extract_actions_from_statements(stmts)
        self.assertIn("iam:passrole", cmap)
        # conditions are stored as-is when they're a dict; _stmt wraps dict in a list via "conditions" key
        self.assertEqual(cmap["iam:passrole"], [cond])

    def test_non_dict_statement_skipped(self):
        actions, _ = extract_actions_from_statements(["not-a-dict", None])
        self.assertEqual(actions, set())

    def test_empty_input(self):
        actions, cmap = extract_actions_from_statements([])
        self.assertEqual(actions, set())
        self.assertEqual(cmap, {})


class TestDiffStatements(unittest.TestCase):
    def test_added_permissions(self):
        base = [_stmt(["iam:PassRole"])]
        head = [_stmt(["iam:PassRole", "iam:CreateUser"])]
        result = diff_statements(base, head)
        self.assertIn("iam:createuser", result["added"])
        self.assertNotIn("iam:passrole", result["added"])

    def test_removed_permissions(self):
        base = [_stmt(["iam:PassRole", "iam:CreateUser"])]
        head = [_stmt(["iam:PassRole"])]
        result = diff_statements(base, head)
        self.assertIn("iam:createuser", result["removed"])
        self.assertNotIn("iam:passrole", result["removed"])

    def test_before_is_base_actions(self):
        base = [_stmt(["iam:PassRole", "iam:CreateUser"])]
        head = [_stmt(["iam:PassRole"])]
        result = diff_statements(base, head)
        self.assertIn("iam:passrole", result["before"])
        self.assertIn("iam:createuser", result["before"])

    def test_empty_base(self):
        head = [_stmt(["iam:CreateUser"])]
        result = diff_statements([], head)
        self.assertIn("iam:createuser", result["added"])
        self.assertEqual(result["removed"], set())
        self.assertEqual(result["before"], set())

    def test_empty_head(self):
        base = [_stmt(["iam:CreateUser"])]
        result = diff_statements(base, [])
        self.assertIn("iam:createuser", result["removed"])
        self.assertEqual(result["added"], set())

    def test_conditions_map_only_for_added(self):
        cond = {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
        base = [_stmt(["iam:CreateUser"])]
        head = [_stmt(["iam:CreateUser", "iam:PassRole"], conditions=cond)]
        result = diff_statements(base, head)
        # iam:passrole is newly added and has a condition
        self.assertIn("iam:passrole", result["conditions_map"])
        # iam:createuser is NOT newly added (pre-existing) so not in conditions_map
        self.assertNotIn("iam:createuser", result["conditions_map"])

    def test_before_conditions_map_for_preexisting(self):
        cond = {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
        base = [_stmt(["iam:PassRole"], conditions=cond)]
        head = [_stmt(["iam:PassRole", "iam:CreateUser"])]
        result = diff_statements(base, head)
        # iam:passrole is pre-existing and had a condition in base
        self.assertIn("iam:passrole", result["before_conditions_map"])
        # iam:createuser is newly added, not pre-existing
        self.assertNotIn("iam:createuser", result["before_conditions_map"])

    def test_none_inputs_handled(self):
        result = diff_statements(None, None)
        self.assertEqual(result["added"], set())
        self.assertEqual(result["removed"], set())
        self.assertEqual(result["before"], set())


if __name__ == "__main__":
    unittest.main()
