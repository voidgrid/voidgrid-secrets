#!/usr/bin/env bash
# Release gate: CodeQL must have analysed exactly this commit on main, and
# main must have no open high or critical security alert. Dismissing an
# alert on GitHub, with a reason, clears it.
#
#   scripts/codeql-gate.sh COMMIT     (needs GH_TOKEN and GITHUB_REPOSITORY)
set -euo pipefail
commit="${1:?usage: scripts/codeql-gate.sh COMMIT}"
api="repos/${GITHUB_REPOSITORY:?}/code-scanning"

done_for="$(gh api "$api/analyses?ref=refs/heads/main&tool_name=CodeQL&per_page=100" \
  --jq ".[] | select(.commit_sha == \"$commit\") | .category")"
for language in go javascript-typescript actions; do
  grep -qx "/language:$language" <<<"$done_for" || {
    echo "CodeQL has no $language result for $commit on main. Wait for the codeql workflow, then run this again." >&2
    exit 1
  }
done

open="$(gh api --paginate "$api/alerts?ref=refs/heads/main&state=open&tool_name=CodeQL&per_page=100" \
  --jq '.[] | select(.rule.security_severity_level == "high" or .rule.security_severity_level == "critical")
        | "\(.rule.security_severity_level): \(.rule.description) \(.html_url)"')"
if [ -n "$open" ]; then
  echo "Open high or critical CodeQL alerts:" >&2
  echo "$open" >&2
  exit 1
fi
echo "CodeQL: nothing high or critical open"
