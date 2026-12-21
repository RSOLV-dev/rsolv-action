#!/usr/bin/env bash
# Fails if README.md, any docs/**/*.md or any src/**/*.ts (generated PR copy) repeats a public claim the product cannot back.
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
  # The README can't call platform code, so it states no coverage numbers at all (the platform
  # renders them from Rsolv.ProductConfig.coverage/0; see rsolv.dev).
  '[0-9]+\+? (security |detection )patterns'
  '[0-9]+ (programming )?languages'
  'production-tested'
  '(^|[^0-9.])170\+'
  '\b181\+? patterns'
  'only pay for'
  'fixes that get deployed'
  'deployed fixes'
  'not reported \(false positive'
  'every finding[^.]{0,40}(proven|backed by|has a test)'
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
# docs/archived/ and docs/rfcs/ hold superseded or dated design history (e.g. the 2025 pattern-tier
# plan, weekly RFC progress notes); they are not presented as current product claims, so they are
# not scanned.
# Generated customer copy (PR bodies, commit messages) lives in src/; tests may quote banned text.
hit=0
grep -rnEi --include='*.md' --exclude-dir=archived --exclude-dir=rfcs "${args[@]}" README.md docs && hit=1
grep -rnEi --include='*.ts' --exclude-dir=__tests__ --exclude='*.test.ts' "${args[@]}" src && hit=1
if [ "$hit" = 1 ]; then
  echo "check-readme-claims: banned claim(s) above; see rsolv-platform MSP Task M3" >&2
  exit 1
fi
echo "check-readme-claims: ok"
