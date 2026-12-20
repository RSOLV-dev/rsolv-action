#!/usr/bin/env bash
# Fails if README.md or docs/*.md repeats a public claim the product cannot back.
# Same banned list as rsolv-platform test/rsolv_web/marketing_consistency_test.exs; update both together.
set -euo pipefail
cd "$(dirname "$0")/.."
banned=(
  'source code never leaves GitHub'
  'only (sends )?encrypted (code )?snippets'
  'never stored on disk'
  'never stores source code'
  'never collect or store your actual source code'
  'no code storage'
  'no false positives'
  '200 findings'
  '180\+'
  'not wired yet'
  'only vulnerability metadata'
  'metadata only'
  'improve our security patterns and AI models'
  'regular security audits'
  'major cloud providers'
)
args=()
for b in "${banned[@]}"; do args+=(-e "$b"); done
shopt -s nullglob
if grep -nEi "${args[@]}" README.md docs/*.md; then
  echo "check-readme-claims: banned claim(s) above; see rsolv-platform MSP Task M3" >&2
  exit 1
fi
echo "check-readme-claims: ok"
