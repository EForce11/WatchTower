#!/usr/bin/env bash
# PostToolUse hook: format the Go file that was just edited. A syntax error is
# reported back to Claude (exit 2); the edit itself is kept.
set -u

command -v jq >/dev/null || { echo "gofmt hook: jq not found, skipped" >&2; exit 1; }
command -v gofmt >/dev/null || { echo "gofmt hook: gofmt not found, skipped" >&2; exit 1; }
file=$(jq -r '.tool_input.file_path // empty')

case "$file" in
  *.pb.go) exit 0 ;;
  *.go) ;;
  *) exit 0 ;;
esac
[ -f "$file" ] || exit 0

if ! out=$(gofmt -w "$file" 2>&1); then
  echo "gofmt failed: $out" >&2
  exit 2
fi
exit 0
