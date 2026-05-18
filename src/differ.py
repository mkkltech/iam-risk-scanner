def normalize_actions(actions):
    """Handle both string and list formats, and lowercase for comparison"""
    if isinstance(actions, str):
        actions = [actions]
    return {action.lower() for action in actions if isinstance(action, str) and action}

def extract_actions_from_statements(statements):
    """Extract all Allow actions from a list of statements, plus a conditions_map"""
    actions = set()
    conditions_map = {}
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        effect = stmt.get("effect", "Allow")
        if not isinstance(effect, str) or effect.upper() != "ALLOW":
            continue

        # Detect NotAction — "allow everything except" is often more permissive than intended
        if stmt.get("not_action"):
            actions.add("__notaction__")
            continue

        raw_actions = stmt.get("actions", [])
        if not raw_actions:
            continue
        conditions = stmt.get("conditions")

        for action in normalize_actions(raw_actions):
            actions.add(action)
            if conditions:
                conditions_map.setdefault(action, []).append(conditions)

    return actions, conditions_map

def diff_statements(base_statements, head_statements):
    """Compare base and head IAM statements and return added/removed actions"""
    base_actions, base_conditions = extract_actions_from_statements(base_statements or [])
    head_actions, head_conditions = extract_actions_from_statements(head_statements or [])
    added = head_actions - base_actions

    return {
        "added": added,
        "removed": base_actions - head_actions,
        "before": base_actions,
        # conditions for newly added actions (from head)
        "conditions_map": {action: head_conditions[action] for action in added if action in head_conditions},
        # conditions for pre-existing actions (from base, still present in head)
        "before_conditions_map": {action: base_conditions[action] for action in base_actions if action in base_conditions},
    }
