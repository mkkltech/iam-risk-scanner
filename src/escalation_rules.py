import fnmatch

# Escalation paths sourced from Rhino Security Labs, Spencer Gietzen (2018):
# https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/

def _has_passed_to_service_condition(conditions_list):
    """True if any condition restricts iam:PassedToService (handles Terraform and CloudFormation shapes)."""
    for cond in conditions_list:
        if not isinstance(cond, dict):
            continue
        # Terraform HCL2 shape: {"test": "StringEquals", "variable": "iam:PassedToService", ...}
        if cond.get("variable", "").lower() == "iam:passedtoservice":
            return True
        # CloudFormation shape: {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
        for key_values in cond.values():
            if isinstance(key_values, dict):
                for condition_key in key_values:
                    if condition_key.lower() == "iam:passedtoservice":
                        return True
    return False

ESCALATION_PATHS = {
    "iam:passrole": {
        "display": "iam:PassRole",
        "description": "Allows passing a role to AWS services, commonly abused for privilege escalation.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "iam:createpolicyversion": {
        "display": "iam:CreatePolicyVersion",
        "description": "Allows creating a new policy version with potentially admin-level permissions.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1484"
    },
    "iam:setdefaultpolicyversion": {
        "display": "iam:SetDefaultPolicyVersion",
        "description": "Allows switching to a different policy version which may have more permissions.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1484"
    },
    "iam:createaccesskey": {
        "display": "iam:CreateAccessKey",
        "description": "Allows creating access keys for other IAM users.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1098.001"
    },
    "iam:createloginprofile": {
        "display": "iam:CreateLoginProfile",
        "description": "Allows setting a password for an IAM user, enabling console access.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1078.004"
    },
    "iam:updateloginprofile": {
        "display": "iam:UpdateLoginProfile",
        "description": "Allows changing another IAM user's console password.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1078.004"
    },
    "iam:attachuserpolicy": {
        "display": "iam:AttachUserPolicy",
        "description": "Allows attaching a managed policy directly to a user.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1484"
    },
    "iam:attachgrouppolicy": {
        "display": "iam:AttachGroupPolicy",
        "description": "Allows attaching a managed policy to a group.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1484"
    },
    "iam:attachrolepolicy": {
        "display": "iam:AttachRolePolicy",
        "description": "Allows attaching a managed policy to a role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1484"
    },
    "iam:putuserpolicy": {
        "display": "iam:PutUserPolicy",
        "description": "Allows adding or updating an inline policy on a user.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1484"
    },
    "iam:putgrouppolicy": {
        "display": "iam:PutGroupPolicy",
        "description": "Allows adding or updating an inline policy on a group.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1484"
    },
    "iam:putrolepolicy": {
        "display": "iam:PutRolePolicy",
        "description": "Allows adding or updating an inline policy on a role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1484"
    },
    "iam:addusertogroup": {
        "display": "iam:AddUserToGroup",
        "description": "Allows adding a user to a group with higher privileges.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1098"
    },
    "iam:updateassumerolepolicy": {
        "display": "iam:UpdateAssumeRolePolicy",
        "description": "Allows modifying who can assume a role, potentially granting access to attackers.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1484"
    },
    # PassRole-dependent services — risky on their own, escalate when combined with iam:PassRole
    "lambda:createfunction": {
        "display": "lambda:CreateFunction",
        "description": "Combined with iam:PassRole can allow privilege escalation via Lambda execution role.",
        "risk": "MEDIUM",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "lambda:invokefunction": {
        "display": "lambda:InvokeFunction",
        "description": "Combined with iam:PassRole can allow privilege escalation via Lambda.",
        "risk": "MEDIUM",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "lambda:updatefunctioncode": {
        "display": "lambda:UpdateFunctionCode",
        "description": "Allows updating Lambda function code which may execute with a privileged role.",
        "risk": "MEDIUM",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "glue:createjob": {
        "display": "glue:CreateJob",
        "description": "Combined with iam:PassRole can allow privilege escalation via Glue jobs.",
        "risk": "MEDIUM",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "cloudformation:createstack": {
        "display": "cloudformation:CreateStack",
        "description": "Combined with iam:PassRole can deploy resources with elevated permissions.",
        "risk": "MEDIUM",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "cloudformation:updatestack": {
        "display": "cloudformation:UpdateStack",
        "description": "Combined with iam:PassRole can update existing stacks to deploy resources with elevated permissions.",
        "risk": "MEDIUM",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "sagemaker:createnotebookinstance": {
        "display": "sagemaker:CreateNotebookInstance",
        "description": "Combined with iam:PassRole can create a SageMaker notebook that executes under a privileged role.",
        "risk": "MEDIUM",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "ec2:runinstances": {
        "display": "ec2:RunInstances",
        "description": "Combined with iam:PassRole can launch instances with privileged instance profiles.",
        "risk": "MEDIUM",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "sts:assumerole": {
        "display": "sts:AssumeRole",
        "description": "Allows switching into another role which may have higher privileges.",
        "risk": "HIGH",
        "mitre": "T1078.004"
    },
    "iam:createrole": {
        "display": "iam:CreateRole",
        "description": "Allows creating a new IAM role which can then have admin policies attached.",
        "risk": "HIGH",
        "mitre": "T1136.003"
    },
    "iam:createuser": {
        "display": "iam:CreateUser",
        "description": "Allows creating a new IAM user which can then be granted elevated permissions.",
        "risk": "HIGH",
        "mitre": "T1136.003"
    },
    "iam:updateaccesskey": {
        "display": "iam:UpdateAccessKey",
        "description": "Allows reactivating disabled access keys, restoring access for a principal.",
        "risk": "HIGH",
        "mitre": "T1098.001"
    },
    "iam:detachuserpolicy": {
        "display": "iam:DetachUserPolicy",
        "description": "Allows removing restrictive managed policies from a user.",
        "risk": "HIGH",
        "mitre": "T1484"
    },
    "iam:detachrolepolicy": {
        "display": "iam:DetachRolePolicy",
        "description": "Allows removing restrictive managed policies from a role.",
        "risk": "HIGH",
        "mitre": "T1484"
    },
    "iam:detachgrouppolicy": {
        "display": "iam:DetachGroupPolicy",
        "description": "Allows removing restrictive managed policies from a group.",
        "risk": "HIGH",
        "mitre": "T1484"
    },
    "iam:deleteuserpolicy": {
        "display": "iam:DeleteUserPolicy",
        "description": "Allows deleting inline policies from a user, potentially removing restrictions.",
        "risk": "HIGH",
        "mitre": "T1484"
    },
    "iam:deleterolepolicy": {
        "display": "iam:DeleteRolePolicy",
        "description": "Allows deleting inline policies from a role, potentially removing restrictions.",
        "risk": "HIGH",
        "mitre": "T1484"
    },
    "sts:assumeroot": {
        "display": "sts:AssumeRoot",
        "description": "Allows assuming root-level privileges in member accounts.",
        "risk": "HIGH",
        "source": "AWS",
        "mitre": "T1078.004"
    },
    "*": {
        "display": "*",
        "description": "Full admin wildcard — grants unrestricted access to all AWS services.",
        "risk": "HIGH",
        "source": "AWS"
    },
    "lambda:addpermission": {
        "display": "lambda:AddPermission",
        "description": "Allows adding resource-based policies to a Lambda function, enabling cross-account invocation.",
        "risk": "MEDIUM",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    "iam:deletepolicyversion": {
        "display": "iam:DeletePolicyVersion",
        "description": "Combined with iam:CreatePolicyVersion, enables policy version rotation to inject admin permissions.",
        "risk": "MEDIUM",
        "mitre": "T1484"
    },
    "sts:assumerolewithsaml": {
        "display": "sts:AssumeRoleWithSAML",
        "description": "Allows federation-based role assumption via SAML, potentially bypassing MFA and standard controls.",
        "risk": "HIGH",
        "mitre": "T1078.004"
    },
    "sts:assumerolewithwebidentity": {
        "display": "sts:AssumeRoleWithWebIdentity",
        "description": "Allows federation-based role assumption via web identity tokens (OIDC), which may be forgeable.",
        "risk": "HIGH",
        "mitre": "T1078.004"
    },
    "iam:createservicelinkedrole": {
        "display": "iam:CreateServiceLinkedRole",
        "description": "Allows creating service-linked roles with pre-defined permissions that may exceed intended scope.",
        "risk": "MEDIUM",
        "mitre": "T1136.003"
    },
    "iam:deactivatemfadevice": {
        "display": "iam:DeactivateMFADevice",
        "description": "Allows deactivating MFA for IAM users, weakening authentication security.",
        "risk": "MEDIUM",
        "mitre": "T1556"
    },
    "iam:deletevirtualmfadevice": {
        "display": "iam:DeleteVirtualMFADevice",
        "description": "Allows deleting virtual MFA devices, potentially removing MFA protection from accounts.",
        "risk": "MEDIUM",
        "mitre": "T1556"
    },
    "__notaction__": {
        "display": "NotAction (allow-all-except)",
        "description": "Policy uses NotAction with Allow effect, granting all actions except those listed. This is often more permissive than intended.",
        "risk": "HIGH",
        "source": "AWS"
    },
}

COMBO_ESCALATION = [
    {
        "actions": {"lambda:createfunction", "iam:passrole"},
        "description": "Creating a Lambda function with iam:PassRole allows execution with a privileged role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"lambda:updatefunctioncode", "iam:passrole"},
        "description": "Updating Lambda code with iam:PassRole allows code execution under a privileged role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"ec2:runinstances", "iam:passrole"},
        "description": "Launching EC2 instances with iam:PassRole allows attaching a privileged instance profile.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"cloudformation:createstack", "iam:passrole"},
        "description": "Creating CloudFormation stacks with iam:PassRole can deploy resources with elevated permissions.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"cloudformation:updatestack", "iam:passrole"},
        "description": "Updating a CloudFormation stack with iam:PassRole can redeploy resources with elevated permissions.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"glue:createjob", "iam:passrole"},
        "description": "Creating Glue jobs with iam:PassRole allows execution under a privileged role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"glue:updatejob", "iam:passrole"},
        "description": "Updating an existing Glue job with iam:PassRole allows replacing code to run under a privileged role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"sagemaker:createtrainingjob", "iam:passrole"},
        "description": "Creating a SageMaker training job with iam:PassRole allows arbitrary code execution under a privileged role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"sagemaker:createnotebookinstance", "iam:passrole"},
        "description": "Creating a SageMaker notebook with iam:PassRole allows interactive code execution under a privileged role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"codebuild:createproject", "iam:passrole"},
        "description": "Creating a CodeBuild project with iam:PassRole allows build-time code execution under a privileged role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"datapipeline:createpipeline", "iam:passrole"},
        "description": "Creating a DataPipeline with iam:PassRole allows pipeline execution under a privileged role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"ecs:runtask", "iam:passrole"},
        "description": "Running an ECS task with iam:PassRole allows container execution under a privileged task role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"ssm:startautomationexecution", "iam:passrole"},
        "description": "Starting SSM automation with iam:PassRole allows execution of automation documents under a privileged role.",
        "risk": "HIGH",
        "source": "Rhino Security Labs",
        "mitre": "T1548"
    },
    {
        "actions": {"iam:createpolicyversion", "iam:deletepolicyversion"},
        "description": "Together these allow rotating policy versions to inject and activate admin-level permissions.",
        "risk": "HIGH",
        "mitre": "T1484"
    },
]


def _build_wildcard_sets(actions):
    """Return (wildcard_services, full_wildcard) for a set of lowercase action strings."""
    wildcard_services = set()
    full_wildcard = False
    for action in actions:
        if action == "*":
            full_wildcard = True
        elif action.endswith(":*"):
            wildcard_services.add(action.split(":")[0])
    return wildcard_services, full_wildcard


def _is_satisfied(action, literal_set, wildcard_services, full_wildcard):
    """True if action is present literally, covered by a service/full wildcard, or matched by a partial wildcard pattern (e.g. iam:Pass*)."""
    if action in literal_set or full_wildcard:
        return True
    if ":" in action and action.split(":")[0] in wildcard_services:
        return True
    # partial wildcard patterns like iam:Pass* (excludes service wildcards iam:* handled above)
    return any(
        ("*" in pattern or "?" in pattern)
        and not pattern.endswith(":*")
        and fnmatch.fnmatch(action, pattern)
        for pattern in literal_set
    )


def _wildcard_source_key(action, literal_set, wildcard_services, full_wildcard):
    """Return the actual key in a sources_map that covers the given action.

    Resolves exact matches, full wildcards, service wildcards (iam:*), and
    partial wildcard patterns (iam:Pass*) to the key stored in the sources_map.
    """
    if action in literal_set:
        return action
    if full_wildcard and "*" in literal_set:
        return "*"
    if ":" in action:
        service = action.split(":")[0]
        if service in wildcard_services:
            return service + ":*"
    # partial wildcard patterns like iam:Pass*
    for pattern in literal_set:
        if ("*" in pattern or "?" in pattern) and not pattern.endswith(":*") and fnmatch.fnmatch(action, pattern):
            return pattern
    return action


def check_escalation(added_actions, conditions_map=None, before_conditions_map=None, sources_map=None, before_actions=None, removed_actions=None, before_sources_map=None):
    """Check added actions against known escalation paths and combo rules"""
    findings = []
    matched = set()        # actions matched by service-wildcard findings
    combo_consumed = set() # actions consumed by matched combos

    for action in added_actions:
        if action.endswith(":*"):
            service = action.split(":")[0]
            findings.append({
                "action": action,
                "display": action,
                "description": f"Service-level wildcard grants full access to all {service.upper()} actions, including privilege escalation paths.",
                "risk": "HIGH",
                "type": "single",
                "new": True,
                "files": (sources_map or {}).get(action.lower(), [])
            })
            matched.add(action)

    added_lower = {action.lower() for action in added_actions}
    before_lower = {action.lower() for action in (before_actions or set())}
    removed_lower = {action.lower() for action in (removed_actions or set())}
    # effective = true final state: pre-existing minus removals, plus new additions
    effective_lower = (before_lower - removed_lower) | added_lower

    eff_wildcard_services, eff_full_wildcard = _build_wildcard_sets(effective_lower)
    added_wildcard_services, added_full_wildcard = _build_wildcard_sets(added_lower)
    before_wildcard_services, before_full_wildcard = _build_wildcard_sets(before_lower)

    def _eff_satisfied(action):
        return _is_satisfied(action, effective_lower, eff_wildcard_services, eff_full_wildcard)

    def _added_satisfied(action):
        return _is_satisfied(action, added_lower, added_wildcard_services, added_full_wildcard)

    for combo in COMBO_ESCALATION:
        if all(_eff_satisfied(combo_action) for combo_action in combo["actions"]) and any(_added_satisfied(combo_action) for combo_action in combo["actions"]):
            files = []
            for combo_action in combo["actions"]:
                if _added_satisfied(combo_action):
                    key = _wildcard_source_key(combo_action, added_lower, added_wildcard_services, added_full_wildcard)
                    files.extend((sources_map or {}).get(key, []))
                else:
                    key = _wildcard_source_key(combo_action, before_lower, before_wildcard_services, before_full_wildcard)
                    files.extend((before_sources_map or {}).get(key, []))
            findings.append({
                "action": " + ".join(sorted(combo["actions"])),
                "display": " + ".join(sorted(combo["actions"])),
                "description": combo["description"],
                "risk": combo["risk"],
                "type": "combo",
                "new": True,
                "source": combo.get("source"),
                "mitre": combo.get("mitre"),
                "files": list(dict.fromkeys(files))
            })
            combo_consumed.update(combo["actions"])

    matched_services = {act.split(":")[0] for act in matched if act.endswith(":*")}

    for path_key, rule in ESCALATION_PATHS.items():
        if path_key in combo_consumed:
            continue
        if ":" in path_key and path_key.split(":")[0] in matched_services:
            continue
        is_exact = path_key in effective_lower
        is_partial = not is_exact and any(
            ("*" in pattern or "?" in pattern)
            and pattern != "*"
            and not pattern.endswith(":*")
            and fnmatch.fnmatch(path_key, pattern)
            for pattern in effective_lower
        )
        if not is_exact and not is_partial:
            continue

        is_new = path_key in added_lower or any(
            ("*" in pattern or "?" in pattern)
            and pattern != "*"
            and not pattern.endswith(":*")
            and fnmatch.fnmatch(path_key, pattern)
            for pattern in added_lower
        )
        risk = rule["risk"]
        description = rule["description"]
        if path_key == "iam:passrole":
            cond_source = conditions_map if is_new else before_conditions_map
            cond_list = (cond_source or {}).get("iam:passrole", [])
            if _has_passed_to_service_condition(cond_list):
                risk = "MEDIUM"
                description += " (restricted via iam:PassedToService condition)"

        if is_new:
            source_key = _wildcard_source_key(path_key, added_lower, added_wildcard_services, added_full_wildcard)
            files = (sources_map or {}).get(source_key, [])
        else:
            source_key = _wildcard_source_key(path_key, before_lower, before_wildcard_services, before_full_wildcard)
            files = (before_sources_map or {}).get(source_key, [])

        findings.append({
            "action": path_key,
            "display": rule["display"],
            "description": description,
            "risk": risk,
            "type": "single",
            "new": is_new,
            "source": rule.get("source"),
            "mitre": rule.get("mitre"),
            "files": files,
        })

    return findings
