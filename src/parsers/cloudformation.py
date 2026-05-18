import json
import yaml

class CloudFormationLoader(yaml.SafeLoader):
    pass

def _ignore_tag(loader, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    elif isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)

def _ignore_tag_multi(loader, tag_suffix, node):
    return _ignore_tag(loader, node)

for _tag in ["!Sub", "!Ref", "!If", "!Select", "!Split", "!Join",
             "!GetAtt", "!FindInMap", "!Base64", "!Condition",
             "!ImportValue", "!Transform", "!And", "!Or", "!Not", "!Equals",
             "!Cidr", "!GetAZs"]:
    CloudFormationLoader.add_constructor(_tag, _ignore_tag)

CloudFormationLoader.add_multi_constructor("!", _ignore_tag_multi)

_MAX_NESTED_NODES = 500


def is_cloudformation(filepath):
    try:
        with open(filepath) as file_obj:
            content = file_obj.read()
        try:
            parsed = yaml.load(content, Loader=CloudFormationLoader)
        except yaml.YAMLError:
            parsed = json.loads(content)
        return isinstance(parsed, dict) and "Resources" in parsed
    except Exception:
        return False


def extract_iam_statements(filepath):
    if not filepath:
        return []

    try:
        with open(filepath) as file_obj:
            content = file_obj.read()

        try:
            template = yaml.load(content, Loader=CloudFormationLoader)
        except yaml.YAMLError:
            template = json.loads(content)

    except Exception as error:
        print(f"Warning: Could not parse CloudFormation file {filepath}: {error}")
        return []

    if not isinstance(template, dict):
        return []

    statements = []
    resources = template.get("Resources", {})

    for resource_name, resource in resources.items():
        if not isinstance(resource, dict):
            continue

        rtype = resource.get("Type", "")
        props = resource.get("Properties", {})

        if not isinstance(props, dict):
            continue

        if rtype in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
            doc = props.get("PolicyDocument", {})
            statements.extend(_extract_from_policy_document(doc))

        elif rtype == "AWS::IAM::Role":
            trust_doc = props.get("AssumeRolePolicyDocument", {})
            statements.extend(_extract_from_policy_document(trust_doc))
            _extract_inline_policies(props, statements)

        elif rtype in ("AWS::IAM::User", "AWS::IAM::Group"):
            _extract_inline_policies(props, statements)

        else:
            _scan_nested_policies(props, statements)

    return statements

def _extract_inline_policies(props, statements):
    for policy in props.get("Policies", []):
        if not isinstance(policy, dict):
            continue
        doc = policy.get("PolicyDocument", {})
        statements.extend(_extract_from_policy_document(doc))

def _normalize_to_list(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []

def _extract_from_policy_document(doc):
    if not isinstance(doc, dict):
        return []
    normalized = []
    for stmt in doc.get("Statement", []):
        if not isinstance(stmt, dict):
            continue
        normalized.append({
            "effect": stmt.get("Effect", "Allow"),
            "actions": _normalize_to_list(stmt.get("Action", [])),
            "not_action": _normalize_to_list(stmt.get("NotAction", [])),
            "resources": _normalize_to_list(stmt.get("Resource", [])),
            "conditions": _normalize_to_list(stmt.get("Condition", [])),
        })
    return normalized

def _scan_nested_policies(props, statements, _depth=0, _node_counter=None):
    if _node_counter is None:
        _node_counter = [0]
    if not isinstance(props, dict) or _depth > 10:
        return
    for key, value in props.items():
        _node_counter[0] += 1
        if _node_counter[0] > _MAX_NESTED_NODES:
            return
        if key == "PolicyDocument" and isinstance(value, dict):
            statements.extend(_extract_from_policy_document(value))
        elif isinstance(value, dict):
            _scan_nested_policies(value, statements, _depth + 1, _node_counter)
        elif isinstance(value, list):
            for item in value:
                _scan_nested_policies(item, statements, _depth + 1, _node_counter)
