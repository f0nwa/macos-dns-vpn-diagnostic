#!/usr/bin/env bats
# Проверяет неинтерактивный режим (--domain/--yes/--output), добавленный
# специально для того, чтобы скрипт можно было гонять в CI и в bats без
# участия человека за консолью.

load 'lib/extract'

# Полный скрипт гоняем тем же bash, что у пользователей macOS (/bin/bash 3.2),
# даже если сам bats запущен под более новым bash из Homebrew.
SCRIPT_BASH="${SCRIPT_BASH:-/bin/bash}"

setup() {
  OUT_FILE="$(mktemp -u)/ci_report.txt"
  mkdir -p "$(dirname "$OUT_FILE")"
}

teardown() {
  rm -f "$OUT_FILE"
}

@test "--help prints usage and exits 0" {
  run "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: macos-dns-test.sh"* ]]
}

@test "unknown flag is rejected with exit code 2" {
  run "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --nonsense </dev/null
  [ "$status" -eq 2 ]
}

@test "--domain with invalid format is rejected with exit code 2, no hang" {
  run timeout 10 "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --domain=notadomain --yes </dev/null
  [ "$status" -eq 2 ]
  [[ "$output" == *"Некорректный --domain"* ]]
}

@test "full non-interactive run completes and produces a well-formed report" {
  run timeout 90 "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --domain=example.com --yes --output="$OUT_FILE" < /dev/null
  [ "$status" -eq 0 ]
  [ -f "$OUT_FILE" ]
  grep -q '>> DNS_ONLY_RESULT' "$OUT_FILE"
  grep -q '>> E2E_RESULT' "$OUT_FILE"
  grep -q '>> PRIMARY_CLASSIFICATION' "$OUT_FILE"
  grep -q '>> EVIDENCE_MATRIX' "$OUT_FILE"
  grep -q 'PRIMARY_CLASSIFICATION=' "$OUT_FILE"
  grep -q '>> EXTERNAL_DNS_PROBE' "$OUT_FILE"
  grep -q '>> INTERFACE_IP_ADDRESSES' "$OUT_FILE"
  grep -q '>> EXTERNAL_IP' "$OUT_FILE"
  grep -q '>> CROSS_RESOLVER_CONSISTENCY' "$OUT_FILE"
  grep -q 'external_probe_skipped=' "$OUT_FILE"
}

@test "--output writes to the exact path given, not \$(pwd)" {
  run timeout 90 "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --domain=example.com --yes --output="$OUT_FILE" < /dev/null
  [ "$status" -eq 0 ]
  [ -f "$OUT_FILE" ]
}

@test "--no-external-dns skips independent DNS probes and marks it in the report" {
  run timeout 90 "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --domain=example.com --yes --no-external-dns --output="$OUT_FILE" < /dev/null
  [ "$status" -eq 0 ]
  [ -f "$OUT_FILE" ]
  grep -q '>> EXTERNAL_DNS_PROBE' "$OUT_FILE"
  grep -q '>> EXTERNAL_IP' "$OUT_FILE"
  grep -q 'skipped=yes reason=disabled_by_flag' "$OUT_FILE"
  grep -q 'external_probe_skipped=yes' "$OUT_FILE"
  ! grep -q 'external_resolvers_ok=' "$OUT_FILE"
}
