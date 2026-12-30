"""GitHub repository force-push protection via branch rulesets (`polinrider-shield lock`)."""

from __future__ import annotations

import json
from typing import Any, Sequence

from .config import RULE_NAME, run_cmd


def gh_api(*args: str, body: dict[str, Any] | None = None) -> Any:
    stdin = json.dumps(body).encode("utf-8") if body is not None else None
    proc = run_cmd("gh", "api", *args, ok=False, stdin=stdin)
    if proc.returncode != 0:
        err = (proc.stderr.decode(errors="replace").strip() or "no response").splitlines()[-1][:200]
        raise RuntimeError(err)
    out = proc.stdout.decode(errors="replace").strip()
    return json.loads(out) if out else None


def get_lock_ruleset_id(repo: str) -> int | None:
    rulesets = gh_api(f"repos/{repo}/rulesets?includes_parents=false&per_page=100") or []
    for rule in rulesets:
        if rule.get("name") == RULE_NAME and rule.get("enforcement") == "active":
            return int(rule["id"])
    return None


def list_admin_repos() -> list[str]:
    out = run_cmd(
        "gh",
        "api",
        "--paginate",
        "user/repos?per_page=100",
        "--jq",
        ".[] | select(.permissions.admin and (.archived | not)) | .full_name",
    )
    return out.split()


def list_push_repos() -> list[str]:
    out = run_cmd(
        "gh",
        "api",
        "--paginate",
        "user/repos?per_page=100",
        "--jq",
        ".[] | select(.permissions.push) | .full_name",
    )
    return out.split()


def manage_locks(
    repos: Sequence[str] | None = None,
    *,
    enable: bool = False,
    disable: bool = False,
) -> tuple[list[dict[str, str]], int]:
    """Inspect, enable, or disable non-fast-forward GitHub rulesets across repos."""
    if run_cmd("gh", "auth", "status", ok=False).returncode != 0:
        raise RuntimeError("Log in to GitHub CLI first: gh auth login")

    target_repos = list(repos) if repos else list_admin_repos()
    results: list[dict[str, str]] = []
    counts = {"locked": 0, "open": 0, "failed": 0}

    for repo in target_repos:
        try:
            rule_id = get_lock_ruleset_id(repo)
            if enable and rule_id is None:
                gh_api(
                    "-X",
                    "POST",
                    f"repos/{repo}/rulesets",
                    "--input",
                    "-",
                    body={
                        "name": RULE_NAME,
                        "target": "branch",
                        "enforcement": "active",
                        "bypass_actors": [],
                        "conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}},
                        "rules": [{"type": "non_fast_forward"}],
                    },
                )
                rule_id = get_lock_ruleset_id(repo)
            elif disable and rule_id is not None:
                gh_api("-X", "DELETE", f"repos/{repo}/rulesets/{rule_id}")
                rule_id = get_lock_ruleset_id(repo)

            state = "locked" if rule_id is not None else "open"
            counts[state] += 1
            results.append({"repo": repo, "state": state, "detail": ""})
        except RuntimeError as exc:
            counts["failed"] += 1
            msg = str(exc)
            if "Upgrade to" in msg:
                msg = "private repo (GitHub requires a paid plan for rulesets on private repos)"
            results.append({"repo": repo, "state": "failed", "detail": msg})

    rc = 0 if counts["failed"] == 0 and (not enable or counts["locked"] == len(target_repos)) else 1
    return results, rc
