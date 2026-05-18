import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import unittest

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")
TF_FIXTURE = os.path.join(FIXTURES_DIR, "terraform", "main.tf")
CFN_FIXTURE = os.path.join(FIXTURES_DIR, "cloudformation", "template.yaml")


class TestTerraformParser(unittest.TestCase):
    def setUp(self):
        from parsers.terraform import extract_iam_statements
        self.extract = extract_iam_statements

    def test_returns_list(self):
        stmts = self.extract(TF_FIXTURE)
        self.assertIsInstance(stmts, list)

    def test_extracts_allow_statements(self):
        stmts = self.extract(TF_FIXTURE)
        self.assertTrue(len(stmts) > 0)

    def test_actions_include_passrole(self):
        stmts = self.extract(TF_FIXTURE)
        all_actions = []
        for stmt in stmts:
            actions = stmt.get("actions") or stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            all_actions.extend(a.lower() for a in actions)
        self.assertIn("iam:passrole", all_actions)

    def test_actions_include_createfunction(self):
        stmts = self.extract(TF_FIXTURE)
        all_actions = []
        for stmt in stmts:
            actions = stmt.get("actions") or stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            all_actions.extend(a.lower() for a in actions)
        self.assertIn("lambda:createfunction", all_actions)

    def test_nonexistent_file_returns_empty(self):
        stmts = self.extract("/nonexistent/path/main.tf")
        self.assertEqual(stmts, [])

    def test_none_filepath_returns_empty(self):
        stmts = self.extract(None)
        self.assertEqual(stmts, [])


class TestCloudFormationParser(unittest.TestCase):
    def setUp(self):
        from parsers.cloudformation import extract_iam_statements
        self.extract = extract_iam_statements

    def test_returns_list(self):
        stmts = self.extract(CFN_FIXTURE)
        self.assertIsInstance(stmts, list)

    def test_extracts_allow_statements(self):
        stmts = self.extract(CFN_FIXTURE)
        self.assertTrue(len(stmts) > 0)

    def test_actions_include_createuser(self):
        stmts = self.extract(CFN_FIXTURE)
        all_actions = []
        for stmt in stmts:
            actions = stmt.get("actions", [])
            if isinstance(actions, str):
                actions = [actions]
            all_actions.extend(a.lower() for a in actions)
        self.assertIn("iam:createuser", all_actions)

    def test_actions_include_createaccesskey(self):
        stmts = self.extract(CFN_FIXTURE)
        all_actions = []
        for stmt in stmts:
            actions = stmt.get("actions", [])
            if isinstance(actions, str):
                actions = [actions]
            all_actions.extend(a.lower() for a in actions)
        self.assertIn("iam:createaccesskey", all_actions)

    def test_nonexistent_file_returns_empty(self):
        stmts = self.extract("/nonexistent/path/template.yaml")
        self.assertEqual(stmts, [])

    def test_none_filepath_returns_empty(self):
        stmts = self.extract(None)
        self.assertEqual(stmts, [])


if __name__ == "__main__":
    unittest.main()
