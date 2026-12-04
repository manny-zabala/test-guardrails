"""Keep only the `overrides` list from the team's parsed override file.

A team's file must not be able to change any other guardrails data (the list of items we skip ourselves),
so everything except the `overrides` list is thrown away here.

Usage: extract_overrides.py parsed.json > overrides.json
"""
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)

# `conftest parse` may wrap the content under the file name. Unwrap a single wrapper.
if isinstance(data, dict) and "overrides" not in data and len(data) == 1:
    only = next(iter(data.values()))
    if isinstance(only, dict):
        data = only

entries = data.get("overrides", []) if isinstance(data, dict) else []
if not isinstance(entries, list):
    entries = []

json.dump({"overrides": entries}, sys.stdout)
