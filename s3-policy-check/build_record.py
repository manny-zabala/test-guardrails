"""Build one small record of a guardrails run.

Reads the Conftest result (JSON) and writes a record with who ran it, what happened, and
every override that was used. The record is printed in the job log, added to the job
summary, and saved to a file. A later step can upload that file.

Usage: build_record.py result.json record.json
"""
import datetime
import json
import os
import sys

result_path, record_path = sys.argv[1], sys.argv[2]

failures, warnings = [], []
passed = 0
have_result = os.path.exists(result_path) and os.path.getsize(result_path) > 0

if have_result:
    with open(result_path, encoding="utf-8") as f:
        for item in json.load(f) or []:
            passed += item.get("successes") or 0
            failures += [x.get("msg", "") for x in item.get("failures") or []]
            warnings += [x.get("msg", "") for x in item.get("warnings") or []]

overrides_used, overrides_expired, not_checked, other_warnings = [], [], [], []
for w in warnings:
    if w.startswith("NOT CHECKED") and "#record=" in w:
        item = json.loads(w.split("#record=", 1)[1])
        item["message"] = w.split(" #record=", 1)[0]
        not_checked.append(item)
    elif w.startswith("OVERRIDE USED") and "#record=" in w:
        overrides_used.append(json.loads(w.split("#record=", 1)[1]))
    elif w.startswith("OVERRIDE EXPIRED"):
        overrides_expired.append(w)
    else:
        other_warnings.append(w)

if not have_result:
    outcome = "error"
elif failures:
    outcome = "fail"
else:
    outcome = "pass"

env = os.environ
record = {
    "time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "repo": env.get("GITHUB_REPOSITORY", ""),
    "run_id": env.get("GITHUB_RUN_ID", ""),
    "run_attempt": env.get("GITHUB_RUN_ATTEMPT", ""),
    "workflow": env.get("GITHUB_WORKFLOW", ""),
    "ref": env.get("GITHUB_REF", ""),
    "sha": env.get("GITHUB_SHA", ""),
    "actor": env.get("GITHUB_ACTOR", ""),
    "outcome": outcome,
    "tests_passed": passed,
    "failures": failures,
    "overrides_used": overrides_used,
    "overrides_expired": overrides_expired,
    "not_checked": not_checked,
    "warnings": other_warnings,
}

with open(record_path, "w", encoding="utf-8") as f:
    json.dump(record, f, indent=2)

print("::group::Guardrails record")
print(json.dumps(record, indent=2))
print("::endgroup::")

for n in not_checked:
    print(f"::warning title=Guardrails could not check this yet::{n['message']}")

for o in overrides_used:
    print(
        f"::warning title=Guardrails override used::{o['rule']} on {o['resource']}. "
        f"Reason: {o['reason']}. Ticket: {o['ticket']}. Expires: {o['expires']}."
    )

summary_path = env.get("GITHUB_STEP_SUMMARY")
if summary_path:
    lines = [
        "### Guardrails",
        "",
        f"Result: **{outcome.upper()}** ({passed} checks passed, {len(failures)} failed, "
        f"{len(overrides_used)} overrides used)",
        "",
    ]
    if failures:
        lines += ["**Failures**", ""] + [f"- {m}" for m in failures] + [""]
    if overrides_used:
        lines += [
            "**Overrides used**",
            "",
            "| Rule | Resource | Reason | Ticket | Expires |",
            "|---|---|---|---|---|",
        ]
        lines += [
            f"| {o['rule']} | {o['resource']} | {o['reason']} | {o['ticket']} | {o['expires']} |"
            for o in overrides_used
        ]
        lines += [""]
    if not_checked:
        lines += ["**Not checked yet (will be checked on the next plan)**", ""] + [f"- {n['message']}" for n in not_checked] + [""]
    if overrides_expired:
        lines += ["**Expired overrides (no longer apply)**", ""] + [f"- {m}" for m in overrides_expired] + [""]
    with open(summary_path, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
