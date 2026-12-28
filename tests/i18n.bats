#!/usr/bin/env bats
# Двуязычный интерфейс: язык по DNS_DIAG_LANG или по языку macOS; английские
# строки есть у каждого пользовательского сообщения.

load 'lib/extract'

SCRIPT_BASH="${SCRIPT_BASH:-/bin/bash}"
# Кириллица в байтах UTF-8 (grep -P без -P-режима локали работает одинаково на macOS и Linux).
CYRILLIC=$'[\xd0\xd1][\x80-\xbf]'

setup() {
  source_fns detect_lang
  OUT_FILE="$(mktemp -u)/i18n_report.txt"
  mkdir -p "$(dirname "$OUT_FILE")"
}

teardown() {
  rm -f "$OUT_FILE"
}

@test "tx: выбирает строку по LANG_UI" {
  LANG_UI=ru
  [ "$(tx "english" "русский")" = "русский" ]
  LANG_UI=en
  [ "$(tx "english" "русский")" = "english" ]
}

@test "detect_lang: DNS_DIAG_LANG имеет приоритет над языком системы" {
  LANG=ru_RU.UTF-8 DNS_DIAG_LANG=en detect_lang
  [ "$LANG_UI" = "en" ]
  LANG=en_US.UTF-8 DNS_DIAG_LANG=ru detect_lang
  [ "$LANG_UI" = "ru" ]
  DNS_DIAG_LANG=zh detect_lang
  [ "$LANG_UI" = "zh" ]
  DNS_DIAG_LANG=tr_TR detect_lang
  [ "$LANG_UI" = "tr" ]
  DNS_DIAG_LANG=es-ES detect_lang
  [ "$LANG_UI" = "es" ]
  DNS_DIAG_LANG=de_DE detect_lang
  [ "$LANG_UI" = "de" ]
}

@test "detect_lang: без DNS_DIAG_LANG берёт язык macOS (AppleLanguages), иначе локаль" {
  unset DNS_DIAG_LANG SUDO_USER
  defaults() { printf '(\n    "ru-RU",\n    "en-RU"\n)\n'; }
  detect_lang
  [ "$LANG_UI" = "ru" ]
  defaults() { printf '(\n    "zh-Hans-CN",\n    "en-US"\n)\n'; }
  detect_lang
  [ "$LANG_UI" = "zh" ]
  defaults() { printf '(\n    "tr-TR",\n    "en-US"\n)\n'; }
  detect_lang
  [ "$LANG_UI" = "tr" ]
  defaults() { printf '(\n    "es-ES",\n    "en-US"\n)\n'; }
  detect_lang
  [ "$LANG_UI" = "es" ]
  defaults() { printf '(\n    "de-DE",\n    "en-US"\n)\n'; }
  detect_lang
  [ "$LANG_UI" = "de" ]
  defaults() { printf '(\n    "en-RU",\n    "ru-RU"\n)\n'; }
  detect_lang
  [ "$LANG_UI" = "en" ]
  defaults() { return 1; }
  LC_ALL=ru_RU.UTF-8 detect_lang
  [ "$LANG_UI" = "ru" ]
  LC_ALL=fr_FR.UTF-8 detect_lang
  [ "$LANG_UI" = "en" ]
}

@test "--help: справка на всех 6 языках (en, ru, zh, tr, es, de)" {
  run env DNS_DIAG_LANG=en "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Skip the interactive prompt"* ]]
  run env DNS_DIAG_LANG=ru "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Пропустить интерактивный ввод"* ]]
  run env DNS_DIAG_LANG=zh "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"跳过交互式输入"* ]]
  run env DNS_DIAG_LANG=tr "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Etkileşimli girişi atla"* ]]
  run env DNS_DIAG_LANG=es "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Omitir la entrada interactiva"* ]]
  run env DNS_DIAG_LANG=de "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Interaktive Eingabe überspringen"* ]]
}

@test "английский прогон: ни консоль, ни отчёт не содержат кириллицы" {
  run env DNS_DIAG_LANG=en timeout 90 "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --domain=example.com --yes --no-open --no-external-dns --output="$OUT_FILE" < /dev/null
  [ "$status" -eq 0 ]
  ! printf '%s' "$output" | grep -q "$CYRILLIC"
  ! grep -q "$CYRILLIC" "$OUT_FILE"
  [[ "$output" == *"Check result"* ]]
}

@test "русский прогон: итоговый блок на русском" {
  run env DNS_DIAG_LANG=ru timeout 90 "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --domain=example.com --yes --no-open --no-external-dns --output="$OUT_FILE" < /dev/null
  [ "$status" -eq 0 ]
  [[ "$output" == *"Результат проверки"* ]]
}

@test "в коде нет непереведённых строк: кириллица вне комментариев только в каталоге i18n, tx и справке" {
  # Разрешено: автогенерируемый каталог i18n, русская ветка --help, ответы д/н и tx.
  run awk '
    /^# >>> I18N_CATALOG_BEGIN$/ { in_cat = 1; next }
    /^# <<< I18N_CATALOG_END$/ { in_cat = 0; next }
    /<<.USAGE.$/ { in_usage = 1; next }
    /^USAGE$/ { in_usage = 0; next }
    in_cat || in_usage || /^[[:space:]]*#/ { next }
    /[\xd0\xd1][\x80-\xbf]/ && $0 !~ /tx "/ && $0 !~ /hint="\[Д\/н\]"/ \
      && $0 !~ /y\|Y\|yes\|YES\|д/ && $0 !~ /n\|N\|no\|NO\|н/ { print NR": "$0 }
  ' "$SCRIPT_UNDER_TEST"
  [ -z "$output" ] || { echo "$output" >&3; false; }
}

@test "каталоги locales/*.tsv синхронизированы со скриптом и покрывают все ключи txm" {
  run python3 "$(dirname "$SCRIPT_UNDER_TEST")/scripts/build-i18n.py" --check
  [ "$status" -eq 0 ]
}
