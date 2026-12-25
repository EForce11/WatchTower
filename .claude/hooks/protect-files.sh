#!/usr/bin/env bash
# PreToolUse hook: refuse edits to generated protobuf code and to migrations
# that are already on master. Exit 2 blocks the edit and shows stderr to Claude.
# This is a guard against mistakes, not a security boundary: it does not see
# changes made through shell commands. CI's Proto job catches generated drift.
set -u

command -v jq >/dev/null || { echo "protect-files: jq not found, check skipped" >&2; exit 1; }
file=$(jq -r '.tool_input.file_path // empty')
[ -n "$file" ] || exit 0

case "$file" in
  */pkg/synapse/v1/*.pb.go)
    echo "Blocked: $file is generated. Edit the .proto file under proto/ and run 'make proto'." >&2
    exit 2
    ;;
  */deployments/sql/migrations/*.sql)
    dir=$(dirname "$file")
    name=$(basename "$file")
    for ref in origin/master master; do
      git -C "$dir" rev-parse --verify --quiet "$ref" >/dev/null 2>&1 || continue
      if git -C "$dir" cat-file -e "$ref:./$name" 2>/dev/null; then
        echo "Blocked: migration $name is already on master. Add a new numbered migration instead." >&2
        exit 2
      fi
      break
    done
    ;;
esac
exit 0
