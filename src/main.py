import hashlib
import os
import re
import sys
import subprocess
import tempfile
from github import Auth, Github
from parsers.terraform import extract_iam_statements as parse_tf
from parsers.cloudformation import extract_iam_statements as parse_cf, is_cloudformation
from differ import diff_statements
from escalation_rules import check_escalation
from reporter import generate_report

SUPPORTED_EXTENSIONS = {
    ".tf": parse_tf,
    ".json": parse_cf,
    ".yaml": parse_cf,
    ".yml": parse_cf,
}

# Require ref names to start with alphanumeric to prevent leading-hyphen git flag injection
_BASE_REF_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._/\-]*$')


def _is_safe_path(filepath):
    """Return False if filepath is absolute or contains '..' (path traversal prevention)."""
    if not filepath or os.path.isabs(filepath):
        return False
    return not os.path.normpath(filepath).startswith("..")


def validate_inputs():
    """Validate all required environment variables and return them, or exit with a clear error."""
    errors = []

    github_token = os.environ.get("INPUT_GITHUB-TOKEN", "").strip()
    if not github_token:
        errors.append("Missing required input: github-token. Add it to your workflow with: github-token: ${{ secrets.GITHUB_TOKEN }}")

    repo_name = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo_name:
        errors.append("Missing GITHUB_REPOSITORY environment variable. This should be set automatically by GitHub Actions.")

    base_ref = os.environ.get("GITHUB_BASE_REF", "").strip()
    if not base_ref:
        base_ref = "main"
        print("Warning: GITHUB_BASE_REF not set, defaulting to 'main'")
    if not _BASE_REF_RE.match(base_ref):
        errors.append(
            f"Invalid GITHUB_BASE_REF value '{base_ref}': must contain only alphanumeric characters, "
            "hyphens, underscores, slashes, and dots."
        )

    # PR number: prefer explicit input, then parse from GITHUB_REF (refs/pull/123/merge)
    pr_number = os.environ.get("INPUT_PR-NUMBER", "").strip()
    if not pr_number:
        github_ref = os.environ.get("GITHUB_REF", "")
        parts = github_ref.split("/")
        # refs/pull/123/merge → parts[2] == "123"
        if len(parts) >= 3 and parts[1] == "pull":
            pr_number = parts[2]
        else:
            errors.append(
                "Could not determine PR number. Set it explicitly with: pr-number: ${{ github.event.pull_request.number }}"
            )
    if pr_number and not pr_number.isdigit():
        errors.append(
            f"Invalid PR number '{pr_number}': must be a positive integer. "
            "Set it explicitly with: pr-number: ${{ github.event.pull_request.number }}"
        )

    severity_threshold = os.environ.get("INPUT_SEVERITY-THRESHOLD", "HIGH").strip().upper()
    if severity_threshold not in ("HIGH", "MEDIUM"):
        print(f"Warning: Invalid severity-threshold '{severity_threshold}'. Defaulting to HIGH. Valid values: HIGH, MEDIUM")
        severity_threshold = "HIGH"

    fail_on_findings = os.environ.get("INPUT_FAIL-ON-FINDINGS", "true").strip().lower() != "false"

    if errors:
        for err in errors:
            print(f"ERROR: {err}")
        sys.exit(1)

    return github_token, repo_name, base_ref, pr_number, severity_threshold, fail_on_findings


def ensure_base_ref_available(base_ref):
    """Fetch base branch so the diff is available without requiring fetch-depth: 0."""
    # If origin/base_ref already exists and a merge base is reachable, nothing to do.
    merge_base = subprocess.run(
        ["git", "merge-base", f"origin/{base_ref}", "HEAD"],
        capture_output=True, text=True
    )
    if merge_base.returncode == 0:
        print(f"Merge base already available for origin/{base_ref}")
        return

    # Shallow fetch — avoids pulling full history on large repos.
    result = subprocess.run(
        ["git", "fetch", "origin", base_ref, "--depth=50"],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(f"Warning: Could not fetch base ref {base_ref}: {result.stderr}")
        return

    # Re-check; if still no merge base, the branch diverged beyond depth=50 — unshallow.
    merge_base = subprocess.run(
        ["git", "merge-base", f"origin/{base_ref}", "HEAD"],
        capture_output=True, text=True
    )
    if merge_base.returncode != 0:
        print("No merge base found with depth=50, fetching full history...")
        unshallow = subprocess.run(
            ["git", "fetch", "origin", base_ref, "--unshallow"],
            capture_output=True, text=True
        )
        if unshallow.returncode != 0:
            print(f"Warning: Could not unshallow base ref {base_ref}: {unshallow.stderr.strip()}")
            return

    print(f"Successfully fetched origin/{base_ref}")


def get_changed_files(base_ref):
    """Get list of files changed in this PR"""
    result = subprocess.run(
        ["git", "diff", "--name-only", f"origin/{base_ref}...HEAD"],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(f"Warning: git diff failed (exit {result.returncode}): {result.stderr.strip()}")
        return []
    return result.stdout.strip().splitlines()


def get_file_at_base(filepath, base_ref, tmp_dir):
    """Get file content at base branch and write to a temp file in tmp_dir"""
    result = subprocess.run(
        ["git", "show", f"origin/{base_ref}:{filepath}"],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        return None  # file is new, no base version

    # include a hash of the original path to avoid temp filename collisions
    path_hash = hashlib.md5(filepath.encode()).hexdigest()[:8]
    ext = os.path.splitext(filepath)[1]
    tmp_path = os.path.join(tmp_dir, f"base_{path_hash}{ext}")
    with open(tmp_path, "w") as file_obj:
        file_obj.write(result.stdout)
    return tmp_path


def post_pr_comment(token, repo_name, pr_number, body):
    """Post or update existing bot comment on PR"""
    github_client = Github(auth=Auth.Token(token))
    repo = github_client.get_repo(repo_name)
    pr = repo.get_pull(int(pr_number))

    marker = "<!-- iam-permission-scanner -->"
    full_body = marker + "\n" + body

    for comment in pr.get_issue_comments():
        if marker in comment.body:
            comment.edit(full_body)
            return

    pr.create_issue_comment(full_body)


def main():
    # GitHub Actions mounts the workspace owned by runner user, but container runs as root.
    result = subprocess.run(
        ["git", "config", "--global", "--add", "safe.directory", "/github/workspace"],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(f"Warning: Could not set safe.directory: {result.stderr.strip()}")

    github_token, repo_name, base_ref, pr_number, severity_threshold, fail_on_findings = validate_inputs()

    ensure_base_ref_available(base_ref)

    changed_files = get_changed_files(base_ref)

    all_added = set()
    all_removed = set()
    all_before = set()
    all_conditions_map = {}        # conditions on newly added actions (head only)
    all_before_conditions_map = {} # conditions on pre-existing actions (base only)
    all_sources_map = {}
    all_before_sources_map = {}
    scanned_count = 0

    with tempfile.TemporaryDirectory(prefix="iam-risk-scanner-") as tmp_dir:
        for filepath in changed_files:
            if not _is_safe_path(filepath):
                print(f"Warning: Skipping unsafe path '{filepath}' (contains path traversal or absolute path)")
                continue

            ext = os.path.splitext(filepath)[1].lower()
            if ext not in SUPPORTED_EXTENSIONS:
                continue

            base_path = get_file_at_base(filepath, base_ref, tmp_dir)

            # For JSON/YAML, independently detect CloudFormation format for head and base.
            # A file may be converted to/from CF in this PR, so we cannot assume both
            # sides have the same format.
            if ext in (".json", ".yaml", ".yml"):
                head_parser = parse_cf if (os.path.exists(filepath) and is_cloudformation(filepath)) else None
                base_parser = parse_cf if (base_path and is_cloudformation(base_path)) else None
                if not head_parser and not base_parser:
                    continue
            else:
                head_parser = base_parser = SUPPORTED_EXTENSIONS[ext]

            scanned_count += 1
            print(f"Scanning: {filepath}")

            try:
                base_statements = base_parser(base_path) if base_parser and base_path else []
                head_statements = head_parser(filepath) if head_parser and os.path.exists(filepath) else []
            except Exception as parse_error:
                print(f"Warning: Could not parse '{filepath}': {parse_error}. Skipping.")
                continue

            diff = diff_statements(base_statements, head_statements)
            all_added.update(diff["added"])
            all_removed.update(diff["removed"])
            all_before.update(diff["before"])
            # keep new-action conditions and pre-existing conditions separate so
            # a conditioned pre-existing grant cannot mask an unconditioned new grant
            for action, conds in diff.get("conditions_map", {}).items():
                all_conditions_map.setdefault(action, []).extend(conds)
            for action, conds in diff.get("before_conditions_map", {}).items():
                all_before_conditions_map.setdefault(action, []).extend(conds)
            for action in diff["added"]:
                all_sources_map.setdefault(action, []).append(filepath)
            for action in diff["before"]:
                all_before_sources_map.setdefault(action, []).append(filepath)

    if not all_added and not all_removed:
        print("No IAM permission changes detected.")
        sys.exit(0)

    findings = check_escalation(
        all_added,
        conditions_map=all_conditions_map,
        before_conditions_map=all_before_conditions_map,
        sources_map=all_sources_map,
        before_actions=all_before,
        removed_actions=all_removed,
        before_sources_map=all_before_sources_map,
    )
    report = generate_report(
        {"added": all_added, "removed": all_removed, "before": all_before},
        findings,
        files_scanned=scanned_count,
    )

    print(report)

    try:
        post_pr_comment(github_token, repo_name, pr_number, report)
    except Exception as error:
        print(
            f"Warning: Could not post PR comment ({type(error).__name__}). "
            "Check that github-token has 'pull-requests: write' permission."
        )

    # fail action based on severity threshold — always runs regardless of comment posting
    if fail_on_findings:
        risk_levels = [finding["risk"] for finding in findings]
        if severity_threshold == "HIGH" and "HIGH" in risk_levels:
            print("HIGH risk permissions detected. Failing check.")
            sys.exit(1)
        elif severity_threshold == "MEDIUM" and any(level in risk_levels for level in ["HIGH", "MEDIUM"]):
            print("MEDIUM+ risk permissions detected. Failing check.")
            sys.exit(1)


if __name__ == "__main__":
    main()
