#!/usr/bin/env bash
# Writes one small record of a guardrails run. Plain shell: no Python, no jq.
#
# The record has who ran it, whether it passed, and the full Conftest result pasted in as one
# field ("result"). Failures, exceptions used (EXCEPTION USED), expired exceptions and
# NOT CHECKED items are all inside that result. The daily job reads them from there.
#
# Reads from $RUNNER_TEMP: result.json (Conftest JSON), readable.txt (Conftest text).
# Reads from the environment: CHECK_OUTCOME (outcome of the check step) and the GITHUB_* values.
# Writes: $RUNNER_TEMP/guardrails-record.json
set -u

RESULT="$RUNNER_TEMP/result.json"
READABLE="$RUNNER_TEMP/readable.txt"
RECORD="$RUNNER_TEMP/guardrails-record.json"

# Make a value safe to put inside a JSON string.
esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\r' | tr '\n' ' '; }

# error = Conftest gave no result at all (for example a bad input file).
if [ -s "$RESULT" ]; then
  if [ "${CHECK_OUTCOME:-}" = "failure" ]; then OUTCOME=fail; else OUTCOME=pass; fi
  BODY="$(cat "$RESULT")"
else
  OUTCOME=error
  BODY=null
fi

{
  printf '{\n'
  printf '  "time": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '  "repo": "%s",\n' "$(esc "${GITHUB_REPOSITORY:-}")"
  printf '  "run_id": "%s",\n' "$(esc "${GITHUB_RUN_ID:-}")"
  printf '  "run_attempt": "%s",\n' "$(esc "${GITHUB_RUN_ATTEMPT:-}")"
  printf '  "workflow": "%s",\n' "$(esc "${GITHUB_WORKFLOW:-}")"
  printf '  "ref": "%s",\n' "$(esc "${GITHUB_REF:-}")"
  printf '  "sha": "%s",\n' "$(esc "${GITHUB_SHA:-}")"
  printf '  "actor": "%s",\n' "$(esc "${GITHUB_ACTOR:-}")"
  printf '  "outcome": "%s",\n' "$OUTCOME"
  printf '  "result": %s\n' "$BODY"
  printf '}\n'
} > "$RECORD"

echo "::group::Guardrails record"
cat "$RECORD"
echo "::endgroup::"

# The lines a person wants to see. The #record= part is for the daily job, so it is cut here.
LINES=""
if [ -f "$READABLE" ]; then
  LINES="$(grep -E '^(FAIL|WARN) - ' "$READABLE" | sed -e 's/ #record=.*$//' || true)"
fi

# One pop-up per warning (exceptions used, expired exceptions, items not checked).
if [ -n "$LINES" ]; then
  printf '%s\n' "$LINES" | grep -E '^WARN - ' | while IFS= read -r line; do
    echo "::warning title=Guardrails::${line#WARN - }"
  done
fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Guardrails"
    echo
    echo "Result: **$(printf '%s' "$OUTCOME" | tr 'a-z' 'A-Z')**"
    echo
    if [ -n "$LINES" ]; then
      echo '```'
      printf '%s\n' "$LINES"
      echo '```'
    fi
  } >> "$GITHUB_STEP_SUMMARY"
fi
