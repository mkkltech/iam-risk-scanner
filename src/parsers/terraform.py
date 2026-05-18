import json
import hcl2
from hcl2 import SerializationOptions

# Strip quotes and disable explicit_blocks/comments to preserve pre-v8 output structure
_HCL2_OPTS = SerializationOptions(strip_string_quotes=True, explicit_blocks=False, with_comments=False)

def extract_iam_statements(filepath):
    """Extract IAM statements from a Terraform .tf file"""
    if not filepath:
        return []

    try:
        with open(filepath) as f:
            tf = hcl2.load(f, serialization_options=_HCL2_OPTS)
    except Exception as e:
        print(f"Warning: Could not parse Terraform file {filepath}: {e}")
        return []

    statements = []

    for block in tf.get("data", []):
        for policy_doc in block.get("aws_iam_policy_document", {}).values():
            # handle both list and dict formats from hcl2
            if isinstance(policy_doc, list):
                for doc in policy_doc:
                    statements.extend(_extract_from_policy_doc(doc))
            else:
                statements.extend(_extract_from_policy_doc(policy_doc))

    for block in tf.get("resource", []):
        for role in _iter_resources(block, "aws_iam_role"):
            for inline in role.get("inline_policy", []):
                statements.extend(_parse_inline_json_policy(inline.get("policy", "")))

        for resource_type in ("aws_iam_policy", "aws_iam_role_policy",
                              "aws_iam_user_policy", "aws_iam_group_policy"):
            for resource in _iter_resources(block, resource_type):
                statements.extend(_parse_inline_json_policy(resource.get("policy", "")))

    return statements

def _iter_resources(block, resource_type):
    """Iterate over parsed resource dicts, unwrapping hcl2's list wrapping."""
    for resource in block.get(resource_type, {}).values():
        if isinstance(resource, list):
            yield from resource
        else:
            yield resource

def _extract_from_policy_doc(doc):
    """Extract statements from a parsed aws_iam_policy_document block"""
    statements = []
    for stmt in doc.get("statement", []):
        # hcl2 may wrap multiple statement blocks in a list; iterate all of them
        stmt_list = stmt if isinstance(stmt, list) else [stmt]
        for statement in stmt_list:
            if not isinstance(statement, dict):
                continue
            normalized = {
                "effect": statement.get("effect", "Allow"),
                # HCL2 uses "not_actions" (plural); normalize to "not_action" to match differ.py
                "actions": _normalize_to_list(statement.get("actions", [])),
                "not_action": _normalize_to_list(statement.get("not_actions", [])),
                "resources": _normalize_to_list(statement.get("resources", [])),
                "conditions": _normalize_to_list(statement.get("condition", []))
            }
            statements.append(normalized)
    return statements

def _parse_inline_json_policy(policy_json):
    """Parse inline JSON policy string into normalized statements (lowercase keys)"""
    if not policy_json or not isinstance(policy_json, str):
        return []
    try:
        doc = json.loads(policy_json)
        stmts = []
        for stmt in doc.get("Statement", []):
            if not isinstance(stmt, dict):
                continue
            normalized = {
                "effect": stmt.get("Effect", "Allow"),
                "actions": _normalize_to_list(stmt.get("Action", [])),
                "not_action": _normalize_to_list(stmt.get("NotAction", [])),
                "resources": _normalize_to_list(stmt.get("Resource", [])),
                "conditions": _normalize_to_list(stmt.get("Condition", [])),
            }
            stmts.append(normalized)
        return stmts
    except json.JSONDecodeError:
        return []

def _normalize_to_list(value):
    """Ensure value is always a list. Wraps dicts in a list to preserve Condition blocks."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []
