#!/usr/bin/env bash
# Fails if README.md or any docs/**/*.md repeats a public claim the product cannot back.
# Same banned list as rsolv-platform test/rsolv_web/marketing_consistency_test.exs; update both together.
# (The platform also checks one claim across lines, "do not collect ... source code"; grep is line-based.)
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
  'eliminat[a-z]* (all )?false positives'
  'source code[^.]{0,80}not stored'
  'not stored by providers'
  'billing for deployed fixes'
  '200 findings'
  '180\+'
  # Inflated pattern counts verify-pattern-count.yml used to refuse.
  '(^|[^0-9])(448|80)\+'
  'not wired yet'
  'only vulnerability metadata'
  'metadata only'
  'improve our security patterns and AI models'
  'regular security audits'
  'major cloud providers'
)
args=()
for b in "${banned[@]}"; do args+=(-e "$b"); done
# docs/archived/ holds superseded, dated documents kept as history (e.g. the 2025 pattern-tier
# plan); they are not presented as current product claims, so they are not scanned.
if grep -rnEi --include='*.md' --exclude-dir=archived "${args[@]}" README.md docs; then
  echo "check-readme-claims: banned claim(s) above; see rsolv-platform MSP Task M3" >&2
  exit 1
fi
echo "check-readme-claims: ok"
