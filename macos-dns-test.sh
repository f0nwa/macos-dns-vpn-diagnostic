#!/bin/bash
# Description: Полная диагностика DNS/VPN/Proxy на macOS с классификацией причин и e2e-проверкой.
# Author: f0nwa
# Last Modified: 2026-12-29

set -u

SCRIPT_VERSION="2026-12-29"

# Язык интерфейса и отчёта: DNS_DIAG_LANG=ru|en, иначе по языку macOS (русский или английский).
# tx "english" "русский" печатает строку на выбранном языке.
LANG_UI=en
detect_lang() {
  local first="" home=""
  case "${DNS_DIAG_LANG:-}" in
    ru*|RU*) LANG_UI=ru; return 0 ;;
    en*|EN*) LANG_UI=en; return 0 ;;
  esac
  # Под sudo `defaults -g` прочитал бы настройки root: берём настройки реального пользователя.
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    home="$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
    if [ -n "$home" ]; then
      first="$(defaults read "$home/Library/Preferences/.GlobalPreferences" AppleLanguages 2>/dev/null | sed -n '2p')"
    fi
  fi
  [ -n "$first" ] || first="$(defaults read -g AppleLanguages 2>/dev/null | sed -n '2p')"
  [ -n "$first" ] || first="${LC_ALL:-${LANG:-}}"
  first="$(printf '%s' "$first" | tr -d ' "' | tr '[:upper:]' '[:lower:]')"
  case "$first" in
    ru*) LANG_UI=ru ;;
    *) LANG_UI=en ;;
  esac
}
tx() {
  if [ "$LANG_UI" = "ru" ]; then printf '%s' "$2"; else printf '%s' "$1"; fi
}
detect_lang

FLAG_DOMAIN=""
FLAG_YES=0
FLAG_OUTPUT=""
FLAG_VERIFY_INTEGRITY=0
FLAG_NO_EXTERNAL_DNS=0
FLAG_NO_OPEN=0
for _arg in "$@"; do
  case "$_arg" in
    --domain=*) FLAG_DOMAIN="${_arg#--domain=}" ;;
    --yes) FLAG_YES=1 ;;
    --output=*) FLAG_OUTPUT="${_arg#--output=}" ;;
    --verify-integrity) FLAG_VERIFY_INTEGRITY=1 ;;
    --no-external-dns) FLAG_NO_EXTERNAL_DNS=1 ;;
    --no-open) FLAG_NO_OPEN=1 ;;
    -h|--help)
      if [ "$LANG_UI" = "ru" ]; then
        cat <<'USAGE'
Usage: macos-dns-test.sh [--domain=<host>] [--yes] [--output=<path>] [--verify-integrity] [--no-external-dns] [--no-open]

  --domain=<host>       Пропустить интерактивный ввод, тестировать этот домен.
  --yes                 Автоматически подтверждать все y/n запросы (в т.ч. установку Homebrew/python3).
  --output=<path>       Писать отчёт в указанный файл вместо ./<user>_<host>_dns_diag_<ts>.txt.
  --verify-integrity    Перед запуском сверить свой sha256 с checksums.txt из репозитория
                        (требует локальный клон: scripts/integrity-lib.sh должен лежать
                        рядом со скриптом; для one-liner "curl | bash" эта проверка
                        недоступна, см. README).
  --no-external-dns     Не делать дополнительные запросы к независимым внешним DNS/DoH
                        (1.1.1.1, 8.8.8.8, Cloudflare/Google DoH) и сервисам определения внешнего IP.
  --no-open             Не открывать Finder с выделенным отчётом после завершения.

Без флагов скрипт работает как раньше, в интерактивном режиме.
USAGE
      else
        cat <<'USAGE'
Usage: macos-dns-test.sh [--domain=<host>] [--yes] [--output=<path>] [--verify-integrity] [--no-external-dns] [--no-open]

  --domain=<host>       Skip the interactive prompt and test this domain.
  --yes                 Automatically confirm all y/n questions (including installing Homebrew/python3).
  --output=<path>       Write the report to this file instead of ./<user>_<host>_dns_diag_<ts>.txt.
  --verify-integrity    Before running, compare the script's sha256 with checksums.txt from the repository
                        (needs a local clone: scripts/integrity-lib.sh must sit next to the script;
                        not available for the "curl | bash" one-liner, see the README).
  --no-external-dns     Do not make extra queries to independent external DNS/DoH
                        (1.1.1.1, 8.8.8.8, Cloudflare/Google DoH) or external IP lookup services.
  --no-open             Do not open Finder with the report highlighted when finished.

Without flags the script runs interactively.
USAGE
      fi
      exit 0
      ;;
    *)
      echo "$(tx "Unknown argument: $_arg (see --help)" "Неизвестный аргумент: $_arg (см. --help)")" >&2
      exit 2
      ;;
  esac
done

if [ "$FLAG_VERIFY_INTEGRITY" = "1" ]; then
  _self_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
  if [ -n "$_self_dir" ] && [ -r "$_self_dir/scripts/integrity-lib.sh" ]; then
    # shellcheck source=scripts/integrity-lib.sh
    source "$_self_dir/scripts/integrity-lib.sh"
    if ! dns_diag_verify_self "$_self_dir/macos-dns-test.sh"; then
      echo "$(tx "Integrity check failed. Aborting (--verify-integrity)." "Проверка целостности не пройдена. Прерываю выполнение (--verify-integrity).")" >&2
      exit 1
    fi
    echo "$(tx "Integrity check passed (checksums.txt)." "Проверка целостности пройдена (checksums.txt).")"
  else
    echo "$(tx "scripts/integrity-lib.sh not found next to the script: --verify-integrity is unavailable in this run mode (for example, with curl | bash)." "Не найден scripts/integrity-lib.sh рядом со скриптом — --verify-integrity недоступен в этом режиме запуска (например, при curl | bash).")" >&2
    exit 1
  fi
fi

if [ -t 1 ]; then
  clear
fi

ESC=$'\033'

# Тёмный ли фон терминала по ответу на запрос OSC 11: «ESC ] 11 ; rgb:RRRR/GGGG/BBBB ST».
bg_reply_is_dark() {
  local rgb r g b
  rgb="$(printf '%s' "$1" | sed -n 's/.*rgb:\([0-9a-fA-F]*\)\/\([0-9a-fA-F]*\)\/\([0-9a-fA-F]*\).*/\1 \2 \3/p')"
  [ -n "$rgb" ] || return 1
  read -r r g b <<< "$rgb"
  # Компонента может быть из 1-4 hex-цифр: берём старший байт.
  [ "${#r}" -eq 1 ] && r="$r$r"
  [ "${#g}" -eq 1 ] && g="$g$g"
  [ "${#b}" -eq 1 ] && b="$b$b"
  r=$((16#${r:0:2}))
  g=$((16#${g:0:2}))
  b=$((16#${b:0:2}))
  [ $(( (299 * r + 587 * g + 114 * b) / 1000 )) -lt 128 ]
}

# Цвет подсказок и описаний. Серый (ANSI 90) на тёмных темах не виден, а «цвет по
# умолчанию» зависит от темы, поэтому на тёмном фоне берём яркий белый, на светлом
# и если терминал не ответил — цвет по умолчанию. DNS_DIAG_BG=dark|light пропускает запрос.
detail_color() {
  local bg="${DNS_DIAG_BG:-}" saved="" reply=""
  if [ -z "$bg" ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
    saved="$(stty -g </dev/tty 2>/dev/null)" || saved=""
    if [ -n "$saved" ] && stty -echo -icanon min 0 time 2 </dev/tty 2>/dev/null; then
      printf '%s]11;?%s\\' "$ESC" "$ESC" >/dev/tty
      reply="$(dd bs=64 count=1 </dev/tty 2>/dev/null)"
      stty "$saved" </dev/tty 2>/dev/null
      bg_reply_is_dark "$reply" && bg=dark
    fi
  fi
  [ "$bg" = "dark" ] && printf '%s[97m' "$ESC"
  return 0
}

# Цвета только в терминале и без NO_COLOR (https://no-color.org).
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  BOLD="${ESC}[1m"
  CYAN="${ESC}[36m"
  GREEN="${ESC}[32m"
  YELLOW="${ESC}[33m"
  RED="${ESC}[31m"
  MAGENTA="${ESC}[35m"
  RESET="${ESC}[0m"
  DETAIL="$(detail_color)"
else
  BOLD="" CYAN="" GREEN="" YELLOW="" RED="" MAGENTA="" DETAIL="" RESET=""
fi

# Единый вид вывода: заголовок блока, серая деталь, и строки с маркером результата.
title() {
  printf '\n%s%s%s%s\n' "$BOLD" "$CYAN" "$1" "$RESET"
}
info() {
  printf '  %s%s%s\n' "$DETAIL" "$1" "$RESET"
}
warn() {
  printf '  %s! %s%s\n' "$YELLOW" "$1" "$RESET"
}
fail() {
  printf '  %s✗ %s%s\n' "$RED" "$1" "$RESET"
}
ok() {
  printf '  %s✓%s %s%s%s\n' "$GREEN" "$RESET" "$DETAIL" "$1" "$RESET"
}

# Читаем интерактивные ответы из TTY, даже если скрипт запускается из pipe.
if [ "${DNS_DIAG_NO_TTY:-0}" != "1" ] && [ -r /dev/tty ]; then
  exec 3</dev/tty
else
  exec 3<&0
fi

say_step() {
  flush_step_details
  title "$1"
}
say_step_detail() {
  local msg="$1"
  STEP_DETAILS+=("$msg")
  start_step_spinner "$msg"
}

STEP_DETAILS=()
SPINNER_PID=""
start_step_spinner() {
  local message="$1"
  [ -t 1 ] || return 0
  stop_step_spinner
  local cols max_len display_message
  cols="$(tput cols 2>/dev/null || echo 80)"
  max_len=$((cols - 8))
  if [ "$max_len" -lt 20 ]; then
    max_len=20
  fi
  if [ "${#message}" -gt "$max_len" ]; then
    display_message="${message:0:$((max_len - 3))}..."
  else
    display_message="$message"
  fi
  # Без собственного trap: спиннер завершается только KILL (см. stop_step_spinner).
  (
    local f
    while :; do
      for f in ⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏; do
        printf "\r\033[2K  %s%s%s %s%s%s" "$CYAN" "$f" "$RESET" "$DETAIL" "$display_message" "$RESET"
        sleep 0.1
      done
    done
  ) &
  SPINNER_PID=$!
}
stop_step_spinner() {
  if [ -n "${SPINNER_PID:-}" ] && kill -0 "$SPINNER_PID" 2>/dev/null; then
    # Только KILL, не TERM:
    # - подоболочка наследует глобальный `trap ... TERM`; если TERM приходит в
    #   первые мгновения после fork (подряд идущие say_step_detail), bash 3.2
    #   печатает "run_pending_traps: bad value in trap_list[15]: 0x0";
    # - остановленный (SIGSTOP/SIGTTOU) процесс TERM не получит, и `wait`
    #   повиснет навсегда, а KILL доставляется и остановленному процессу.
    kill -KILL "$SPINNER_PID" 2>/dev/null || true
    wait "$SPINNER_PID" 2>/dev/null || true
  fi
  SPINNER_PID=""
  if [ -t 1 ]; then
    # Очищаем всю текущую строку целиком независимо от длины.
    printf "\r\033[2K"
  fi
}
run_sudo() {
  # Если sudo уже авторизован, не трогаем спиннер.
  if [ "${EUID:-$(id -u)}" -eq 0 ] || sudo -n true 2>/dev/null; then
    sudo -n "$@"
    return $?
  fi

  # Если нужен пароль, останавливаем спиннер, чтобы не ломать строку Password:
  stop_step_spinner
  if [ -t 1 ]; then
    printf "\n"
  fi
  sudo "$@"
}
run_with_timeout() {
  # Портативный аналог `timeout N cmd...`: в BSD/macOS нет системной утилиты
  # timeout (это GNU coreutils), а полагаться на её наличие у конечного
  # пользователя нельзя (скрипт запускается как `curl | bash` на голой
  # macOS). Убивает команду по SIGTERM, если она не уложилась в N секунд.
  local secs="$1"; shift
  "$@" &
  local cmd_pid=$!
  ( sleep "$secs"; kill -TERM "$cmd_pid" 2>/dev/null ) &
  local watchdog_pid=$!
  wait "$cmd_pid" 2>/dev/null
  local rc=$?
  # KILL, а не TERM: сторож наследует глобальный trap TERM, и ранний TERM
  # в bash 3.2 даёт "run_pending_traps: bad value in trap_list[15]".
  kill -KILL "$watchdog_pid" 2>/dev/null
  wait "$watchdog_pid" 2>/dev/null
  return "$rc"
}
SUDO_KEEPALIVE_PID=""
stop_sudo_keepalive() {
  if [ -n "${SUDO_KEEPALIVE_PID:-}" ] && kill -0 "$SUDO_KEEPALIVE_PID" 2>/dev/null; then
    kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
    wait "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
  fi
  SUDO_KEEPALIVE_PID=""
}
start_sudo_keepalive() {
  if [ "${EUID:-$(id -u)}" -eq 0 ]; then
    return 0
  fi
  title "$(tx "Administrator rights required" "Требуются права администратора")"
  info "$(tx "You will now be asked for the local password of your macOS account (the one you use to log in)." "Сейчас потребуется ввести локальный пароль от вашей учётной записи macOS (тот, которым вы входите в систему).")"
  info "$(tx "Characters are not shown while you type, this is normal. Press Enter when done." "Символы при вводе не отображаются, это нормально. После ввода нажмите Enter.")"
  printf '\n'
  if sudo -v -p "$(tx "Mac account password: " "Пароль учётной записи Mac: ")"; then
    (
      while :; do
        sudo -n true 2>/dev/null || exit 0
        sleep 50
      done
    ) &
    SUDO_KEEPALIVE_PID=$!
  else
    warn "$(tx "Could not obtain a sudo session in advance. You may be asked for the password again during the diagnostics." "Не удалось получить sudo-сессию заранее. Возможны дополнительные запросы пароля в ходе диагностики.")"
  fi
}
flush_step_details() {
  local item=""
  if [ "${#STEP_DETAILS[@]}" -eq 0 ]; then
    return
  fi
  stop_step_spinner
  for item in "${STEP_DETAILS[@]}"; do
    ok "$item"
  done
  STEP_DETAILS=()
}
trap 'stop_sudo_keepalive' EXIT INT TERM

USER_TAG="${USER:-user}"
HOST_TAG="$(hostname -s 2>/dev/null || echo host)"
TS_TAG="$(date +%Y%m%d_%H%M%S)"
if [ -n "$FLAG_OUTPUT" ]; then
  OUT="$FLAG_OUTPUT"
else
  OUT="$(pwd)/${USER_TAG}_${HOST_TAG}_dns_diag_${TS_TAG}.txt"
fi

CAUSES=()
add_cause() { CAUSES+=("$1"); }
# Информационные заметки: факты, которые стоит показать, но которые не являются
# проблемой (например, ожидаемый NXDOMAIN от локального DNS при split-DNS через VPN).
NOTES=()
add_note() { NOTES+=("$1"); }
# Ограничения проверки: шаги, которые не удалось выполнить полностью (например,
# macOS не дала доступ к папкам). Наличие хотя бы одной записи = отчёт неполный.
COVERAGE_GAPS=()
add_coverage_gap() { COVERAGE_GAPS+=("$1"); }
# Отказы отдельных DNS-серверов ("server|reason"). Решение, проблема это или
# ожидаемое поведение split-DNS, принимает classify_dns_server_failures().
DNS_SERVER_FAILS=()

ask_yes_no() {
  # ask_yes_no "вопрос" [y|n — ответ по умолчанию, n если не указан] ["описание"]
  # Возвращает 0 для «да» и 1 для «нет»; повторяет запрос до корректного ответа.
  local question="$1" default="${2:-n}" desc="${3:-}" hint reply="" line
  printf '\n%s?%s %s%s%s\n' "$CYAN" "$RESET" "$BOLD" "$question" "$RESET"
  if [ -n "$desc" ]; then
    while IFS= read -r line; do
      printf '  %s%s%s\n' "$DETAIL" "$line" "$RESET"
    done <<< "$desc"
  fi
  if [ "$FLAG_YES" = "1" ]; then
    printf '  %s›%s %s%s%s\n' "$YELLOW" "$RESET" "$DETAIL" "$(tx "yes (auto, --yes)" "да (авто, --yes)")" "$RESET"
    return 0
  fi
  if [ "$LANG_UI" = "ru" ]; then
    if [ "$default" = "y" ]; then hint="[Д/н]"; else hint="[д/Н]"; fi
  else
    if [ "$default" = "y" ]; then hint="[Y/n]"; else hint="[y/N]"; fi
  fi
  while :; do
    printf '  %s›%s %s%s%s ' "$YELLOW" "$RESET" "$YELLOW" "$hint" "$RESET"
    read -r -u 3 reply || return 1
    case "${reply:-}" in
      "") [ "$default" = "y" ]; return ;;
      y|Y|yes|YES|д|Д|да|Да|ДА) return 0 ;;
      n|N|no|NO|н|Н|нет|Нет|НЕТ) return 1 ;;
      *) warn "$(tx "Please answer y or n." "Введите д или н.")" ;;
    esac
  done
}

RUN_START_EPOCH="$(date +%s)"
TIME_BUDGET_SEC=60
FACTS_FILE="/tmp/dns_diag_facts_${TS_TAG}_$$.tsv"
: > "$FACTS_FILE"

emit_fact() {
  local layer="$1" key="$2" value="$3" source="$4"
  printf '%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$layer" "$key" "$value" "$source" >> "$FACTS_FILE"
}

has_fact() {
  local layer="$1" key="$2" value="${3:-}"
  if [ -n "$value" ]; then
    awk -F'\t' -v l="$layer" -v k="$key" -v v="$value" '($2==l && $3==k && $4==v){found=1} END{exit !found}' "$FACTS_FILE"
  else
    awk -F'\t' -v l="$layer" -v k="$key" '($2==l && $3==k){found=1} END{exit !found}' "$FACTS_FILE"
  fi
}

join_by_semicolon() {
  local out="" item=""
  for item in "$@"; do
    if [ -n "$out" ]; then
      out="${out}; ${item}"
    else
      out="${item}"
    fi
  done
  printf '%s' "$out"
}

escape_ere() {
  printf '%s' "$1" | sed 's/[][(){}.^$*+?|\\]/\\&/g'
}

PYTHON3_SKIP_REASON=""
DETECTED_PYTHON3_BIN=""
detect_primary_python3_bin() {
  # Базовый путь: "обычный" python3 из PATH.
  # Для /usr/bin/python3 обязательно проверяем наличие CLT, чтобы не вызвать установщик.
  local candidate=""
  PYTHON3_SKIP_REASON=""
  DETECTED_PYTHON3_BIN=""

  if ! command -v python3 >/dev/null 2>&1; then
    PYTHON3_SKIP_REASON="python3_missing"
    return 1
  fi

  candidate="$(command -v python3)"
  if [ "$candidate" = "/usr/bin/python3" ] && ! xcode-select -p >/dev/null 2>&1; then
    PYTHON3_SKIP_REASON="apple_stub_missing_clt"
    return 1
  fi

  DETECTED_PYTHON3_BIN="$candidate"
  return 0
}

detect_homebrew_python3_bin() {
  # Фолбэк: python3, установленный через Homebrew.
  local candidate=""
  PYTHON3_SKIP_REASON=""
  DETECTED_PYTHON3_BIN=""

  for candidate in /opt/homebrew/bin/python3 /usr/local/bin/python3; do
    if [ -x "$candidate" ]; then
      DETECTED_PYTHON3_BIN="$candidate"
      return 0
    fi
  done

  PYTHON3_SKIP_REASON="homebrew_python3_missing"
  return 1
}

dig_probe() {
  # Вывод в stdout: result|reason|answers|ips
  # result: ok|fail; reason: NOERROR|NODATA|NXDOMAIN|SERVFAIL|REFUSED|TIMEOUT|UNKNOWN
  # ips: адреса из секции ANSWER через запятую (или "-", если их нет)
  # transport: udp (по умолчанию) | tcp — для отличия "DNS сломан" от "порт 53 фильтруется"
  local domain="$1" rr="$2" server="${3:-}" transport="${4:-udp}" out status answer ips
  local dig_extra=""
  [ "$transport" = "tcp" ] && dig_extra="+tcp"
  if [ -n "$server" ]; then
    # shellcheck disable=SC2086
    out="$(dig +time=2 +tries=1 +noall +comments +answer $dig_extra "$domain" "$rr" @"$server" 2>&1)"
  else
    # shellcheck disable=SC2086
    out="$(dig +time=2 +tries=1 +noall +comments +answer $dig_extra "$domain" "$rr" 2>&1)"
  fi

  status="$(printf '%s\n' "$out" | sed -n 's/.*status: \([A-Z][A-Z]*\),.*/\1/p' | head -1)"
  answer="$(printf '%s\n' "$out" | sed -n 's/.*ANSWER: \([0-9][0-9]*\).*/\1/p' | head -1)"
  [ -z "$answer" ] && answer=0
  ips="$(printf '%s\n' "$out" | awk -v want="$rr" '$0 !~ /^;/ && NF >= 5 && $4 == want {print $5}' | paste -sd, -)"
  [ -z "$ips" ] && ips="-"

  if printf '%s\n' "$out" | grep -Eiq 'timed out|no servers could be reached'; then
    echo "fail|TIMEOUT|$answer|-"
  elif [ "$status" = "NOERROR" ] && [ "$answer" -gt 0 ]; then
    echo "ok|NOERROR|$answer|$ips"
  elif [ "$status" = "NOERROR" ] && [ "$answer" -eq 0 ]; then
    echo "fail|NODATA|0|-"
  elif [ -n "$status" ]; then
    echo "fail|$status|$answer|-"
  else
    echo "fail|UNKNOWN|$answer|-"
  fi
}

nslookup_probe() {
  # Вывод в stdout: result|reason|answers|ips
  local domain="$1" server="${2:-}" out ips
  if [ -n "$server" ]; then
    out="$(nslookup -timeout=2 "$domain" "$server" 2>&1 || true)"
  else
    out="$(nslookup -timeout=2 "$domain" 2>&1 || true)"
  fi
  # Строка сервера в выводе nslookup имеет вид "Address: 1.2.3.4#53" — исключаем
  # её через "$" (конец строки сразу после адреса), чтобы не принять адрес
  # самого резолвера за адрес домена.
  ips="$(printf '%s\n' "$out" | grep -E '^Address:[[:space:]]*[0-9a-fA-F:.]+$' | awk '{print $2}' | paste -sd, -)"
  [ -z "$ips" ] && ips="-"
  if printf '%s\n' "$out" | grep -Eiq 'timed out|no servers could be reached'; then
    echo "fail|TIMEOUT|0|-"
  elif printf '%s\n' "$out" | grep -Eiq 'NXDOMAIN'; then
    echo "fail|NXDOMAIN|0|-"
  elif printf '%s\n' "$out" | grep -Eiq 'SERVFAIL'; then
    echo "fail|SERVFAIL|0|-"
  elif printf '%s\n' "$out" | grep -Eiq 'REFUSED'; then
    echo "fail|REFUSED|0|-"
  elif [ "$ips" != "-" ]; then
    echo "ok|NOERROR|1|$ips"
  else
    echo "fail|UNKNOWN|0|-"
  fi
}

SCOPED_TESTED=0
SCOPED_OK=0
SCOPED_FAIL=0
SCOPED_OK_UTUN=0
SCOPED_OK_NONUTUN=0
SCOPED_BEST_PATH="n/a"
DNS_ONLY_VERDICT="UNKNOWN"
E2E_VERDICT="not_run"
PRIMARY_CLASSIFICATION="unknown"
MOST_LIKELY_LAYER="dns"

# Независимые от локальной сети резолверы для контрольных проверок (не входят
# в DNS_SERVERS, обнаруженные из scutil/networksetup/resolv.conf).
EXTERNAL_DNS_SERVERS="1.1.1.1 8.8.8.8"
EXTERNAL_PROBE_SKIPPED=0
EXTERNAL_ANY_OK=0
EXTERNAL_DOH_OK=0
EXTERNAL_UDP53_ANY_OK=0

ip_is_private() {
  # 0 (true), если это приватный/зарезервированный/loopback/CGNAT IPv4-адрес.
  # Для не-IPv4 (например IPv6) или мусора возвращает 1 (не считаем приватным
  # по этой эвристике) — этого достаточно, т.к. сейчас проверяются только A-записи.
  local ip="$1" a b c d
  case "$ip" in
    ""|"-") return 1 ;;
  esac
  IFS='.' read -r a b c d <<< "$ip"
  case "$a$b$c$d" in
    *[!0-9]*|"") return 1 ;;
  esac
  [ "$a" -eq 10 ] && return 0
  [ "$a" -eq 127 ] && return 0
  [ "$a" -eq 0 ] && return 0
  [ "$a" -eq 169 ] && [ "$b" -eq 254 ] && return 0
  [ "$a" -eq 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ] && return 0
  [ "$a" -eq 192 ] && [ "$b" -eq 168 ] && return 0
  [ "$a" -eq 100 ] && [ "$b" -ge 64 ] && [ "$b" -le 127 ] && return 0
  return 1
}

doh_probe() {
  # Вывод в stdout: provider|result|reason|ips
  # DNS-over-HTTPS к независимому провайдеру (порт 443) в обход UDP/TCP-53 —
  # показывает, блокируется ли именно DNS-порт, а не сеть целиком.
  local domain="$1" rr="$2" provider="$3" url out status ips
  case "$provider" in
    cloudflare) url="https://cloudflare-dns.com/dns-query?name=${domain}&type=${rr}" ;;
    google) url="https://dns.google/resolve?name=${domain}&type=${rr}" ;;
    *) echo "$provider|fail|UNKNOWN_PROVIDER|-"; return ;;
  esac
  out="$(curl -s -m 3 --connect-timeout 3 -H 'accept: application/dns-json' "$url" 2>/dev/null)"
  if [ -z "$out" ]; then
    echo "$provider|fail|NO_RESPONSE|-"
    return
  fi
  status="$(printf '%s' "$out" | sed -n 's/.*"Status":\([0-9]*\).*/\1/p' | head -1)"
  ips="$(printf '%s' "$out" | grep -Eo '"data":"[0-9.]+"' | sed -E 's/"data":"([0-9.]+)"/\1/' | paste -sd, -)"
  [ -z "$ips" ] && ips="-"
  if [ "$status" = "0" ] && [ "$ips" != "-" ]; then
    echo "$provider|ok|NOERROR|$ips"
  elif [ "$status" = "0" ]; then
    echo "$provider|fail|NODATA|-"
  elif [ "$status" = "3" ]; then
    echo "$provider|fail|NXDOMAIN|-"
  else
    echo "$provider|fail|UNKNOWN|-"
  fi
}

run_scoped_resolver_probes() {
  local snapshot="$1" domain="$2"
  local resolver_id if_index iface flags reach ns
  local res_a st_a rs_a an_a ip_a
  local ns_ok

  echo -e "\n>> SCUTIL_SCOPED_NS_PROBE ($domain)" >> "$OUT"

  while IFS=$'\t' read -r resolver_id if_index iface flags reach ns; do
    [ -z "${ns:-}" ] && continue
    SCOPED_TESTED=$((SCOPED_TESTED + 1))
    ns_ok=0

    if command -v dig >/dev/null 2>&1; then
      res_a="$(dig_probe "$domain" A "$ns")"
    else
      res_a="$(nslookup_probe "$domain" "$ns")"
    fi

    st_a="$(printf '%s' "$res_a" | cut -d'|' -f1)"
    rs_a="$(printf '%s' "$res_a" | cut -d'|' -f2)"
    an_a="$(printf '%s' "$res_a" | cut -d'|' -f3)"
    ip_a="$(printf '%s' "$res_a" | cut -d'|' -f4)"

    if [ "$st_a" = "ok" ]; then
      ns_ok=1
      SCOPED_OK=$((SCOPED_OK + 1))
      if [ "$SCOPED_BEST_PATH" = "n/a" ] || { printf '%s' "$SCOPED_BEST_PATH" | grep -q '/na/' && [ "${iface:-na}" != "na" ]; }; then
        SCOPED_BEST_PATH="resolver#${resolver_id}/${iface:-if${if_index}}/$ns"
      fi
      if printf '%s' "${iface:-}" | grep -q '^utun'; then
        SCOPED_OK_UTUN=$((SCOPED_OK_UTUN + 1))
      else
        SCOPED_OK_NONUTUN=$((SCOPED_OK_NONUTUN + 1))
      fi
    else
      SCOPED_FAIL=$((SCOPED_FAIL + 1))
    fi

    echo "resolver#$resolver_id if_index=$if_index iface=${iface:-unknown} ns=$ns flags=${flags:-n/a} reach=${reach:-n/a} A=${st_a}/${rs_a}/${an_a} ips=$ip_a" >> "$OUT"
    emit_fact resolver scoped_probe "resolver=$resolver_id;if_index=$if_index;iface=${iface:-unknown};ns=$ns;a=$st_a/$rs_a/$an_a;ips=$ip_a;ok=$ns_ok" "scutil scoped"
  done < <(
    printf '%s\n' "$snapshot" | awk '
      function flush_block(   i) {
        if (rid == "" || ns_count == 0) return
        for (i = 1; i <= ns_count; i++) {
          print rid "\t" (ifi==""?"na":ifi) "\t" (iface==""?"na":iface) "\t" (flags==""?"na":flags) "\t" (reach==""?"na":reach) "\t" ns_list[i]
        }
      }
      /^[[:space:]]*resolver #[0-9]+/ {
        flush_block()
        rid=$2; gsub("#","",rid)
        ifi=""; iface=""; flags=""; reach=""
        ns_count=0
        delete ns_list
        next
      }
      /if_index[[:space:]]*:/ {
        ifi=$3
        if ($0 ~ /\(/) {
          iface=$0
          sub(/^.*\(/, "", iface)
          sub(/\).*$/, "", iface)
        }
        next
      }
      /flags[[:space:]]*:/ {
        sub(/^[^:]*:[[:space:]]*/, "", $0)
        flags=$0
        next
      }
      /reach[[:space:]]*:/ {
        sub(/^[^:]*:[[:space:]]*/, "", $0)
        reach=$0
        next
      }
      /nameserver\[[0-9]+\][[:space:]]*:/ {
        ns=$3
        if (rid != "" && ns != "") ns_list[++ns_count]=ns
      }
      END {
        flush_block()
      }'
  )

  emit_fact resolver scoped_resolvers_tested "$SCOPED_TESTED" "scutil scoped"
  emit_fact resolver scoped_resolvers_ok "$SCOPED_OK" "scutil scoped"
  emit_fact resolver scoped_resolvers_fail "$SCOPED_FAIL" "scutil scoped"
  emit_fact resolver scoped_best_path "$SCOPED_BEST_PATH" "scutil scoped"
}

classify_dns_server_failures() {
  # Разделяет отказы отдельных DNS-серверов на ожидаемые и реальные проблемы.
  # Ожидаемый случай — split-DNS: системный резолвер домен находит (через VPN/utun
  # или /etc/resolver scope), а остальные серверы (роутер, провайдер) честно
  # отвечают NXDOMAIN/NODATA, потому что домен им неизвестен. Это не сбой, а
  # норма, и в "$(tx "Possible problems" "Возможные проблемы")" такое попадать не должно.
  # Таймауты, SERVFAIL, REFUSED и любые отказы при неработающем системном
  # резолвере по-прежнему считаются проблемами.
  local item srv reason iface expected_list="" expected=0 unexpected=0

  # ${arr[@]+...}: пустой массив под set -u в bash 3.2 (штатный /bin/bash macOS) иначе падает.
  for item in ${DNS_SERVER_FAILS[@]+"${DNS_SERVER_FAILS[@]}"}; do
    srv="${item%%|*}"
    reason="${item#*|}"
    if has_fact resolver system_resolver_ok yes && { [ "$reason" = "NXDOMAIN" ] || [ "$reason" = "NODATA" ]; }; then
      expected=$((expected + 1))
      iface="$(awk -F'\t' -v s="$srv" '
        $2=="resolver" && $3=="scoped_probe" && $4 ~ ("(^|;)ns=" s ";") {
          if (match($4, /iface=[^;]*/)) { v = substr($4, RSTART + 6, RLENGTH - 6); if (v != "na" && v != "unknown") { print v; exit } }
        }' "$FACTS_FILE")"
      expected_list="${expected_list:+$expected_list, }$srv${iface:+ ($iface)}"
    else
      unexpected=$((unexpected + 1))
      add_cause "$(tx "DNS server $srv does not resolve $TEST_DOMAIN (A): $reason" "DNS сервер $srv не резолвит $TEST_DOMAIN (A): $reason")"
    fi
  done

  if [ "$expected" -gt 0 ]; then
    if [ "$SCOPED_OK_UTUN" -gt 0 ] && [ "$SCOPED_OK_NONUTUN" -eq 0 ]; then
      add_note "$(tx "$TEST_DOMAIN resolves only through the VPN (utun); other DNS servers do not know it: expected for split DNS: $expected_list" "$TEST_DOMAIN резолвится только через VPN (utun); остальные DNS его не знают — ожидаемо для split-DNS: $expected_list")"
    else
      add_note "$(tx "DNS servers do not know $TEST_DOMAIN (NXDOMAIN/NODATA), but the system resolver resolves it: expected for split DNS: $expected_list" "DNS серверы не знают $TEST_DOMAIN (NXDOMAIN/NODATA), но системный резолвер его резолвит — ожидаемо для split-DNS: $expected_list")"
    fi
  fi

  emit_fact resolver dns_server_probe_fail_expected "$expected" "split-dns classification"
  emit_fact resolver dns_server_probe_fail_unexpected "$unexpected" "split-dns classification"
}

run_external_dns_probes() {
  # Пробы через заведомо независимые от локальной сети резолверы (1.1.1.1/8.8.8.8):
  # UDP-53, TCP-53 и DoH (443). Позволяет отличить "сломано локально" от "домен
  # реально недоступен/фильтруется снаружи" и поймать избирательную блокировку
  # именно DNS-порта (частый паттерн провайдерской фильтрации).
  local domain="$1" srv res state reason ans ips provider
  local total_count=0 timeout_count=0

  echo -e "\n>> EXTERNAL_DNS_PROBE" >> "$OUT"

  if [ "$FLAG_NO_EXTERNAL_DNS" = "1" ]; then
    EXTERNAL_PROBE_SKIPPED=1
    echo "skipped=yes reason=disabled_by_flag" >> "$OUT"
    emit_fact external probe_skipped yes "disabled_by_flag(--no-external-dns)"
    return
  fi
  emit_fact external probe_skipped no "enabled"

  for srv in $EXTERNAL_DNS_SERVERS; do
    if command -v dig >/dev/null 2>&1; then
      res="$(dig_probe "$domain" A "$srv" udp)"
    else
      res="$(nslookup_probe "$domain" "$srv")"
    fi
    state="$(printf '%s' "$res" | cut -d'|' -f1)"
    reason="$(printf '%s' "$res" | cut -d'|' -f2)"
    ans="$(printf '%s' "$res" | cut -d'|' -f3)"
    ips="$(printf '%s' "$res" | cut -d'|' -f4)"
    total_count=$((total_count + 1))
    [ "$reason" = "TIMEOUT" ] && timeout_count=$((timeout_count + 1))
    if [ "$state" = "ok" ]; then
      EXTERNAL_ANY_OK=1
      EXTERNAL_UDP53_ANY_OK=1
    fi
    echo "udp53 server=$srv result=$state reason=$reason answers=$ans ips=$ips" >> "$OUT"
    emit_fact external dns_probe "server=$srv;transport=udp;result=$state;reason=$reason;answers=$ans;ips=$ips" "dig external"

    if command -v dig >/dev/null 2>&1; then
      res="$(dig_probe "$domain" A "$srv" tcp)"
      state="$(printf '%s' "$res" | cut -d'|' -f1)"
      reason="$(printf '%s' "$res" | cut -d'|' -f2)"
      ips="$(printf '%s' "$res" | cut -d'|' -f4)"
      echo "tcp53 server=$srv result=$state reason=$reason ips=$ips" >> "$OUT"
      emit_fact external dns_probe_tcp "server=$srv;transport=tcp;result=$state;reason=$reason;ips=$ips" "dig +tcp external"
    fi
  done

  if command -v curl >/dev/null 2>&1; then
    for provider in cloudflare google; do
      res="$(doh_probe "$domain" A "$provider")"
      state="$(printf '%s' "$res" | cut -d'|' -f2)"
      reason="$(printf '%s' "$res" | cut -d'|' -f3)"
      ips="$(printf '%s' "$res" | cut -d'|' -f4)"
      total_count=$((total_count + 1))
      [ "$reason" = "NO_RESPONSE" ] && timeout_count=$((timeout_count + 1))
      if [ "$state" = "ok" ]; then
        EXTERNAL_ANY_OK=1
        EXTERNAL_DOH_OK=1
      fi
      echo "doh provider=$provider result=$state reason=$reason ips=$ips" >> "$OUT"
      emit_fact external doh_probe "provider=$provider;result=$state;reason=$reason;ips=$ips" "curl DoH"
      [ "$state" = "ok" ] && break
    done
  fi

  emit_fact external any_ok "$([ "$EXTERNAL_ANY_OK" -eq 1 ] && echo yes || echo no)" "external probes"
  if [ "$total_count" -gt 0 ] && [ "$timeout_count" -eq "$total_count" ]; then
    emit_fact external all_timeout yes "external probes"
  else
    emit_fact external all_timeout no "external probes"
  fi
  if [ "$EXTERNAL_UDP53_ANY_OK" -eq 0 ] && [ "$EXTERNAL_DOH_OK" -eq 1 ]; then
    emit_fact external udp53_blocked_but_doh_ok yes "external probes"
  else
    emit_fact external udp53_blocked_but_doh_ok no "external probes"
  fi
  echo "any_ok=$([ "$EXTERNAL_ANY_OK" -eq 1 ] && echo yes || echo no)" >> "$OUT"
}

run_cross_resolver_consistency_check() {
  # Сравнивает реальные IP-ответы всех уже опрошенных резолверов (обнаруженные
  # системой DNS-серверы, системный резолвер по умолчанию, scoped-резолверы по
  # интерфейсам, независимые внешние) между собой. Расхождение — особенно с
  # приватным/зарезервированным IP у одного из резолверов — куда показательнее,
  # чем отдельные ok/fail по каждому резолверу.
  local consensus mismatch_count=0 private_suspect_count=0
  local utun_mismatch=0 nonutun_mismatch=0
  local label ips_val is_utun ip is_priv

  echo -e "\n>> CROSS_RESOLVER_CONSISTENCY" >> "$OUT"

  consensus="$(awk -F'\t' '
    $2=="resolver" && $3=="dns_server_probe" && $4 ~ /result=ok/ { collect() }
    $2=="resolver" && $3=="system_probe" && $4 ~ /result=ok/ { collect() }
    $2=="resolver" && $3=="scoped_probe" && $4 ~ /a=ok\// { collect() }
    $2=="external" && ($3=="dns_probe" || $3=="doh_probe") && $4 ~ /result=ok/ { collect() }
    function collect() {
      if (match($4, /ips=[^;]*/)) {
        v = substr($4, RSTART + 4, RLENGTH - 4)
        if (v != "-" && v != "") cnt[v]++
      }
    }
    END {
      max = 0; best = "-"
      for (k in cnt) if (cnt[k] > max) { max = cnt[k]; best = k }
      print best
    }' "$FACTS_FILE")"
  [ -z "$consensus" ] && consensus="-"

  emit_fact resolver cross_consensus_ip "$consensus" "cross-resolver check"
  echo "consensus_ip=$consensus" >> "$OUT"

  while IFS=$'\t' read -r label ips_val is_utun; do
    [ -z "$label" ] && continue
    if [ "$ips_val" = "-" ] || [ -z "$ips_val" ]; then
      continue
    fi
    if [ "$consensus" = "-" ] || [ "$ips_val" = "$consensus" ]; then
      echo "$label ips=$ips_val consistent=yes" >> "$OUT"
      continue
    fi
    mismatch_count=$((mismatch_count + 1))
    is_priv=no
    IFS=',' read -ra _cross_ip_arr <<< "$ips_val"
    for ip in "${_cross_ip_arr[@]}"; do
      [ -z "$ip" ] && continue
      if ip_is_private "$ip"; then
        is_priv=yes
        break
      fi
    done
    [ "$is_priv" = "yes" ] && private_suspect_count=$((private_suspect_count + 1))
    case "$is_utun" in
      yes) utun_mismatch=$((utun_mismatch + 1)) ;;
      no) nonutun_mismatch=$((nonutun_mismatch + 1)) ;;
    esac
    echo "$label ips=$ips_val consistent=no private_ip_suspect=$is_priv" >> "$OUT"
    emit_fact resolver cross_mismatch "label=$label;ips=$ips_val;private_ip_suspect=$is_priv;utun=$is_utun" "cross-resolver check"
  done < <(awk -F'\t' '
      $2=="resolver" && $3=="dns_server_probe" && $4 ~ /result=ok/ {
        s = "?"; i = "-"
        if (match($4, /server=[^;]*/)) s = substr($4, RSTART + 7, RLENGTH - 7)
        if (match($4, /ips=[^;]*/)) i = substr($4, RSTART + 4, RLENGTH - 4)
        print "dns_server:" s "\t" i "\tn/a"
      }
      $2=="resolver" && $3=="system_probe" && $4 ~ /result=ok/ {
        i = "-"
        if (match($4, /ips=[^;]*/)) i = substr($4, RSTART + 4, RLENGTH - 4)
        print "system_default\t" i "\tn/a"
      }
      $2=="resolver" && $3=="scoped_probe" && $4 ~ /a=ok\// {
        rid = "?"; ifc = "?"; i = "-"
        if (match($4, /resolver=[0-9]+/)) rid = substr($4, RSTART + 9, RLENGTH - 9)
        if (match($4, /iface=[^;]*/)) ifc = substr($4, RSTART + 6, RLENGTH - 6)
        if (match($4, /ips=[^;]*/)) i = substr($4, RSTART + 4, RLENGTH - 4)
        u = (ifc ~ /^utun/) ? "yes" : "no"
        print "scoped#" rid "/" ifc "\t" i "\t" u
      }
      $2=="external" && $3=="dns_probe" && $4 ~ /result=ok/ {
        s = "?"; i = "-"
        if (match($4, /server=[^;]*/)) s = substr($4, RSTART + 7, RLENGTH - 7)
        if (match($4, /ips=[^;]*/)) i = substr($4, RSTART + 4, RLENGTH - 4)
        print "external:" s "\t" i "\tn/a"
      }
      $2=="external" && $3=="doh_probe" && $4 ~ /result=ok/ {
        p = "?"; i = "-"
        if (match($4, /provider=[^;]*/)) p = substr($4, RSTART + 9, RLENGTH - 9)
        if (match($4, /ips=[^;]*/)) i = substr($4, RSTART + 4, RLENGTH - 4)
        print "doh:" p "\t" i "\tn/a"
      }
    ' "$FACTS_FILE")

  emit_fact resolver cross_mismatch_count "$mismatch_count" "cross-resolver check"
  emit_fact resolver cross_private_ip_suspect_count "$private_suspect_count" "cross-resolver check"
  if [ "$utun_mismatch" -gt 0 ] && [ "$nonutun_mismatch" -eq 0 ]; then
    emit_fact route cross_mismatch_utun_only yes "cross-resolver check"
  else
    emit_fact route cross_mismatch_utun_only no "cross-resolver check"
  fi
  if [ "$nonutun_mismatch" -gt 0 ] && [ "$utun_mismatch" -eq 0 ]; then
    emit_fact interceptor cross_mismatch_nonutun_only yes "cross-resolver check"
  else
    emit_fact interceptor cross_mismatch_nonutun_only no "cross-resolver check"
  fi

  echo "mismatch_count=$mismatch_count" >> "$OUT"
  echo "private_ip_suspect_count=$private_suspect_count" >> "$OUT"
}

run_e2e_curl_probe() {
  local display_domain="$1" probe_domain="${2:-$1}" url_display url_probe meta curl_log ec remote_ip http_code t_dns t_conn t_tls
  local resolve_phase connect_phase tls_phase http_phase note
  url_display="https://$display_domain"
  url_probe="https://$probe_domain"
  curl_log="/tmp/dns_diag_curl_${TS_TAG}_$$.log"

  if ! command -v curl >/dev/null 2>&1; then
    E2E_VERDICT="not_run"
    emit_fact e2e curl_available no "curl"
    return
  fi
  emit_fact e2e curl_available yes "curl"

  # --noproxy '*': прямой путь как у ping/host — без прокси из переменных окружения.
  # Путь через системный прокси (как у браузеров) проверяет run_proxy_e2e_probe.
  meta="$(curl -sS -o /dev/null --noproxy '*' --connect-timeout 3 --max-time 8 -w '%{remote_ip}|%{http_code}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{errormsg}' -v "$url_probe" 2>"$curl_log")"
  ec=$?
  remote_ip="$(printf '%s' "$meta" | cut -d'|' -f1)"
  http_code="$(printf '%s' "$meta" | cut -d'|' -f2)"
  t_dns="$(printf '%s' "$meta" | cut -d'|' -f3)"
  t_conn="$(printf '%s' "$meta" | cut -d'|' -f4)"
  t_tls="$(printf '%s' "$meta" | cut -d'|' -f5)"

  resolve_phase=fail
  connect_phase=fail
  tls_phase=fail
  http_phase=fail
  note=mixed

  if [ -n "$remote_ip" ] && [ "$remote_ip" != "0.0.0.0" ]; then
    resolve_phase=ok
  fi
  if awk "BEGIN{exit !($t_conn > 0)}"; then
    connect_phase=ok
  fi
  if awk "BEGIN{exit !($t_tls > 0)}"; then
    tls_phase=ok
  fi
  if printf '%s' "$http_code" | grep -Eq '^[23][0-9][0-9]$'; then
    http_phase=ok
  fi

  if [ "$ec" -ne 0 ]; then
    if grep -Eiq 'Could not resolve host|Name or service not known|nodename nor servname provided' "$curl_log"; then
      note=dns_issue
    elif grep -Eiq 'Failed to connect|Operation timed out|No route to host|Network is unreachable' "$curl_log"; then
      note=network_issue
    elif grep -Eiq 'SSL|TLS|certificate|handshake' "$curl_log"; then
      note=tls_issue
    else
      note=mixed
    fi
  else
    if [ "$http_phase" = "ok" ]; then
      note=http_ok
    elif [ "$tls_phase" = "fail" ]; then
      note=tls_issue
    else
      note=http_issue
    fi
  fi

  if [ "$http_phase" = "ok" ] && [ "$resolve_phase" = "ok" ] && [ "$connect_phase" = "ok" ] && [ "$tls_phase" = "ok" ]; then
    E2E_VERDICT="PASS"
  elif [ "$resolve_phase" = "fail" ]; then
    E2E_VERDICT="FAIL"
  else
    E2E_VERDICT="DEGRADED"
  fi

  emit_fact e2e resolve_phase "$resolve_phase" "curl"
  emit_fact e2e connect_phase "$connect_phase" "curl"
  emit_fact e2e tls_phase "$tls_phase" "curl"
  emit_fact e2e http_phase "$http_phase" "curl"
  emit_fact e2e http_code "${http_code:-000}" "curl"
  emit_fact e2e remote_ip "${remote_ip:-n/a}" "curl"
  emit_fact e2e dns_time_sec "${t_dns:-0}" "curl"
  emit_fact e2e note "$note" "curl"
  emit_fact e2e verdict "$E2E_VERDICT" "curl"

  echo -e "\n>> E2E_CURL_TRACE ($url_display)" >> "$OUT"
  if [ "$url_probe" != "$url_display" ]; then
    echo "curl_probe_url=$url_probe" >> "$OUT"
  fi
  echo "curl_timing: dns=${t_dns:-0}s connect=${t_conn:-0}s tls=${t_tls:-0}s" >> "$OUT"
  sed -n '1,80p' "$curl_log" >> "$OUT" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Наложение туннелей (overlay): несколько VPN/прокси-клиентов одновременно.
# Типичный случай: клиент A (Happ/xray, v2RayTun, Clash...) выставляет системный
# HTTP(S)/SOCKS-прокси на 127.0.0.1, а клиент B (корпоративный VPN: NGate,
# AnyConnect...) поднимает utun с маршрутами во внутренние сети и split-DNS.
# ping/host/curl идут по таблице маршрутов (через utun B) и работают, а браузеры
# отдают запрос в системный прокси A, который уводит его на свой удалённый
# сервер, откуда внутренний адрес недоступен. Отдельно ловим конфликт маршрутов:
# имя резолвит DNS туннеля B, а трафик к адресу уходит в туннель A/мимо VPN.
# ---------------------------------------------------------------------------

fact_value() {
  # fact_value layer key [default] — последнее значение факта.
  awk -F'\t' -v l="$1" -v k="$2" -v d="${3:-}" '($2==l && $3==k){v=$4; f=1} END{print (f ? v : d)}' "$FACTS_FILE"
}

parse_scutil_proxy() {
  # stdin: вывод `scutil --proxy`. stdout (только верхний уровень словаря,
  # вложенные __SCOPED__ не учитываются):
  #   http|host|port, https|host|port, socks|host|port — только включённые;
  #   pac|url — если включён PAC; exception|pattern — элементы ExceptionsList.
  awk '
    function val(s) { sub(/^[^:]*:[[:space:]]*/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    {
      line=$0
      if (line ~ /^[[:space:]]*}/) { depth--; if (depth < 2) inexc=0; next }
      if (depth == 1 && line ~ /^[[:space:]]*[A-Za-z_]+[[:space:]]*:/) {
        k=line; sub(/^[[:space:]]*/, "", k); sub(/[[:space:]]*:.*$/, "", k)
        if (k == "ExceptionsList") inexc=1; else kv[k]=val(line)
      } else if (depth == 2 && inexc && line ~ /:/) {
        v=val(line); if (v != "") print "exception|" v
      }
      if (line ~ /\{[[:space:]]*$/) depth++
    }
    END {
      if (kv["HTTPEnable"] == "1" && kv["HTTPProxy"] != "") print "http|" kv["HTTPProxy"] "|" (kv["HTTPPort"] == "" ? "80" : kv["HTTPPort"])
      if (kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "") print "https|" kv["HTTPSProxy"] "|" (kv["HTTPSPort"] == "" ? "443" : kv["HTTPSPort"])
      if (kv["SOCKSEnable"] == "1" && kv["SOCKSProxy"] != "") print "socks|" kv["SOCKSProxy"] "|" (kv["SOCKSPort"] == "" ? "1080" : kv["SOCKSPort"])
      if (kv["ProxyAutoConfigEnable"] == "1") print "pac|" kv["ProxyAutoConfigURLString"]
    }'
}

select_https_proxy() {
  # stdin: вывод parse_scutil_proxy. Какой прокси macOS-браузер возьмёт для
  # https:// URL: «Защищённый веб-прокси» (HTTPS), иначе SOCKS. HTTP-прокси
  # для https не используется.
  awk -F'|' '$1=="https"{h=$0} $1=="socks"{s=$0} END{if (h != "") print h; else if (s != "") print s}'
}

proxy_host_is_local() {
  case "$1" in
    127.*|localhost|::1|\[::1\]) return 0 ;;
  esac
  return 1
}

proxy_exception_matches() {
  # proxy_exception_matches host "pattern1<NL>pattern2..." — попадает ли имя в
  # исключения системного прокси (ExceptionsList / «Не использовать прокси для»).
  # Шаблоны с * сравниваются как glob (*.crpt.ru), с ведущей точкой — как
  # суффикс, остальные — точное совпадение. CIDR-исключения (10.0/8) к имени
  # не применяются: браузер сравнивает с ними только IP-литералы в URL.
  local host pat
  host="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  while IFS= read -r pat; do
    [ -z "$pat" ] && continue
    pat="$(printf '%s' "$pat" | tr '[:upper:]' '[:lower:]')"
    case "$pat" in
      *\**)
        # shellcheck disable=SC2254
        case "$host" in $pat) return 0 ;; esac
        ;;
      .*)
        case "$host" in *"$pat") return 0 ;; esac
        ;;
      *)
        [ "$host" = "$pat" ] && return 0
        ;;
    esac
  done <<< "$2"
  return 1
}

parse_utun_owners() {
  # stdin: вывод `lsof -nP`. Процесс, держащий управляющий сокет
  # com.apple.net.utun_control с unit N, владеет интерфейсом utun(N-1).
  # stdout: utunN|pid|command (command обрезан lsof до 9 символов).
  awk '/utun_control/ {
    if (match($0, /unit [0-9]+/)) {
      n = substr($0, RSTART + 5, RLENGTH - 5) + 0
      if (n > 0) print "utun" (n - 1) "|" $2 "|" $1
    }
  }' | sort -u
}

vpn_app_hint() {
  # Человеческое имя клиента по имени процесса и его родителя.
  local s
  s="$(printf '%s %s' "$1" "${2:-}" | tr '[:upper:]' '[:lower:]')"
  case "$s" in
    *happ*) echo "Happ" ;;
    *ngate*|*cryptopro*) echo "CryptoPro NGate" ;;
    *v2raytun*) echo "v2RayTun" ;;
    *hiddify*) echo "Hiddify" ;;
    *foxray*) echo "FoXray" ;;
    *v2rayn*) echo "v2rayN" ;;
    *nekoray*|*nekobox*) echo "NekoRay" ;;
    *clash*|*mihomo*) echo "Clash" ;;
    *shadowrocket*) echo "Shadowrocket" ;;
    *outline*) echo "Outline" ;;
    *amnezia*) echo "AmneziaVPN" ;;
    *tailscale*) echo "Tailscale" ;;
    *wireguard*) echo "WireGuard" ;;
    *pritunl*) echo "Pritunl" ;;
    *tunnelblick*) echo "Tunnelblick" ;;
    *viscosity*) echo "Viscosity" ;;
    *openvpn*) echo "OpenVPN" ;;
    *zerotier*) echo "ZeroTier" ;;
    *hamachi*) echo "LogMeIn Hamachi" ;;
    *warp*|*cloudflare*) echo "Cloudflare WARP" ;;
    *netbird*) echo "NetBird" ;;
    *zscaler*) echo "Zscaler" ;;
    *pulse*|*ivanti*) echo "Ivanti/Pulse Secure" ;;
    *checkpoint*|*tracsrvwrapper*) echo "Check Point" ;;
    *kaspersky*|*ksde*) echo "Kaspersky VPN" ;;
    *windscribe*) echo "Windscribe" ;;
    *surfshark*) echo "Surfshark" ;;
    *expressvpn*) echo "ExpressVPN" ;;
    *anyconnect*|*cisco*|*vpnagent*) echo "Cisco AnyConnect" ;;
    *forti*) echo "FortiClient" ;;
    *globalprotect*|*pangp*) echo "GlobalProtect" ;;
    *mullvad*) echo "Mullvad" ;;
    *proton*) echo "ProtonVPN" ;;
    *nord*) echo "NordVPN" ;;
    *sing-box*|*singbox*) echo "sing-box" ;;
    *xray*|*v2ray*) echo "xray/v2ray" ;;
    *) echo "" ;;
  esac
}

describe_pid() {
  # "comm (PID n[, родитель p]) [Приложение]"
  local pid="$1" fallback="${2:-?}" comm ppid pcomm app out
  comm="$(ps -o comm= -p "$pid" 2>/dev/null | awk -F/ '{print $NF}')"
  [ -n "$comm" ] || comm="$fallback"
  ppid="$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')"
  pcomm=""
  if [ -n "$ppid" ] && [ "$ppid" != "1" ] && [ "$ppid" != "0" ]; then
    pcomm="$(ps -o comm= -p "$ppid" 2>/dev/null | awk -F/ '{print $NF}')"
  fi
  out="$comm (PID $pid"
  [ -n "$pcomm" ] && out="$out, $(tx "parent" "родитель") $pcomm"
  out="$out)"
  app="$(vpn_app_hint "$comm" "$pcomm")"
  # Ядро xray/v2ray само по себе — не приложение: ищем владельца среди запущенных процессов.
  if [ "$app" = "xray/v2ray" ] || [ -z "$app" ]; then
    local guess
    guess="$(vpn_app_hint "$(printf '%s\n' "${PROC_NAMES:-}" | grep -iE 'happ|v2raytun|hiddify|foxray|v2rayn|nekoray|clash|shadowrocket|amnezia|outline' | head -1)")"
    if [ -n "$guess" ] && [ "$app" = "xray/v2ray" ]; then app="$guess"; fi
  fi
  [ -n "$app" ] && out="$out [$app]"
  printf '%s' "$out"
}

route_iface_for() {
  route -n get "$1" 2>/dev/null | awk '/interface:/{print $2; exit}'
}

detect_route_overlaps() {
  # stdin: `netstat -rn -f inet`. Одинаковый префикс (без ifscope-флага I)
  # одновременно на нескольких интерфейсах, хотя бы один из них utun:
  # два туннеля претендуют на одну и ту же сеть. stdout: dest|iface1,iface2
  awk 'NF >= 4 && ($1 ~ /^[0-9]/ || $1 == "default") && $3 !~ /I/ && $4 !~ /^lo/ {
      key = $1 SUBSEP $4
      if (!(key in seen)) { seen[key] = 1; ifs[$1] = (ifs[$1] == "" ? $4 : ifs[$1] "," $4); cnt[$1]++ }
    }
    END { for (d in cnt) if (cnt[d] > 1 && ifs[d] ~ /utun/) print d "|" ifs[d] }' | sort
}

utun_owner_of() {
  # Владелец utun из фактов overlay/utun_owner (см. run_tunnel_overlay_check).
  awk -F'\t' -v u="$1" '$2=="overlay"&&$3=="utun_owner"{split($4,p,"|"); if (p[1]==u) v=p[2]} END{print v}' "$FACTS_FILE"
}

run_proxy_e2e_probe() {
  # Повторяет путь браузера: тот же https-запрос, но через системный прокси.
  local domain="$1" proxy_url="$2" log meta ec http_code t_conn t_tls http_connect note
  log="/tmp/dns_diag_curl_proxy_${TS_TAG}_$$.log"
  ec=0
  PROXY_E2E_VERDICT="not_run"
  command -v curl >/dev/null 2>&1 || return 0
  meta="$(curl -sS -o /dev/null --proxy "$proxy_url" --connect-timeout 4 --max-time 10 \
    -w '%{http_code}|%{time_connect}|%{time_appconnect}|%{http_connect}' -v "https://$domain" 2>"$log")" || ec=$?
  http_code="$(printf '%s' "$meta" | cut -d'|' -f1)"
  t_conn="$(printf '%s' "$meta" | cut -d'|' -f2)"
  t_tls="$(printf '%s' "$meta" | cut -d'|' -f3)"
  http_connect="$(printf '%s' "$meta" | cut -d'|' -f4)"

  if [ "$ec" -eq 0 ] && printf '%s' "$http_code" | grep -Eq '^[23][0-9][0-9]$'; then
    PROXY_E2E_VERDICT="PASS"; note=http_ok
  else
    PROXY_E2E_VERDICT="FAIL"
    if [ "$ec" -eq 7 ] && ! awk "BEGIN{exit !(${t_conn:-0} > 0)}"; then
      note=proxy_unreachable
    elif [ -n "$http_connect" ] && [ "$http_connect" != "000" ] && [ "$http_connect" != "200" ]; then
      note="proxy_refused_connect_$http_connect"
    elif [ "$ec" -eq 28 ]; then
      note=timeout_via_proxy
    elif [ "$ec" -eq 35 ] || [ "$ec" -eq 60 ] || [ "$ec" -eq 51 ]; then
      note=tls_via_proxy
    elif [ "$ec" -eq 0 ]; then
      PROXY_E2E_VERDICT="DEGRADED"; note="http_$http_code"
    else
      note="curl_exit_$ec"
    fi
  fi
  emit_fact overlay proxy_probe_verdict "$PROXY_E2E_VERDICT" "curl --proxy"
  emit_fact overlay proxy_probe_note "$note" "curl --proxy"
  {
    echo "proxy_probe: proxy=$proxy_url exit=$ec http_connect=${http_connect:-000} http_code=${http_code:-000} connect=${t_conn:-0}s tls=${t_tls:-0}s verdict=$PROXY_E2E_VERDICT note=$note"
    sed -n '1,40p' "$log" 2>/dev/null
  } >> "$OUT"
  rm -f "$log"
}

parse_scutil_resolvers() {
  # stdin: `scutil --dns`. stdout: section|rid|iface|order|domain|ns1,ns2|flags
  # section=main (основная конфигурация) или scoped (for scoped queries);
  # iface/domain/order = "-", если не заданы.
  awk '
    function flush() {
      if (rid != "" && ns != "") print section "|" rid "|" (iface == "" ? "-" : iface) "|" (order == "" ? "-" : order) "|" (domain == "" ? "-" : domain) "|" ns "|" flags
      rid = ""; iface = ""; order = ""; domain = ""; ns = ""; flags = ""
    }
    BEGIN { section = "main" }
    /^DNS configuration \(for scoped queries\)/ { flush(); section = "scoped"; next }
    /^[[:space:]]*resolver #[0-9]+/ { flush(); rid = $2; gsub("#", "", rid); next }
    /^[[:space:]]*domain[[:space:]]*:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); domain = v; next }
    /^[[:space:]]*order[[:space:]]*:/ { order = $3; next }
    /^[[:space:]]*flags[[:space:]]*:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); flags = v; next }
    /if_index[[:space:]]*:/ { if ($0 ~ /\(/) { v = $0; sub(/^.*\(/, "", v); sub(/\).*$/, "", v); iface = v } next }
    /nameserver\[[0-9]+\][[:space:]]*:/ { ns = (ns == "" ? $3 : ns "," $3); next }
    END { flush() }'
}

effective_resolver_for() {
  # effective_resolver_for domain < parse_scutil_resolvers: какой резолвер из
  # основной конфигурации системный резолвер возьмёт для имени. Сначала
  # резолвер с самым длинным совпавшим доменом, иначе резолвер без домена с
  # наименьшим order (он стоит первым). mDNS-домены (local, *.arpa) не в счёт.
  # stdout: строка в формате parse_scutil_resolvers.
  awk -F'|' -v d="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" '
    $1 != "main" { next }
    $5 != "-" {
      dom = tolower($5)
      if ((d == dom || substr(d, length(d) - length(dom)) == "." dom) && length(dom) > blen) { blen = length(dom); best = $0 }
      next
    }
    {
      o = ($4 == "-" ? 999999999 : $4 + 0)
      if (def == "" || o < dorder) { def = $0; dorder = o }
    }
    END { print (best != "" ? best : def) }'
}

attribute_resolver_iface() {
  # attribute_resolver_iface "<строка резолвера>" "<все резолверы>" "<VPN-туннели>"
  # Чей это резолвер: свой if_index -> scoped-резолвер с тем же набором
  # nameserver -> туннель, через который маршрутизируется первый nameserver ->
  # единственный VPN-туннель, у которого своего резолвера нет (с пометкой «~»).
  local line="$1" all="$2" tunnels="$3" iface ns first via t owned unowned="" n=0
  iface="$(printf '%s' "$line" | cut -d'|' -f3)"
  ns="$(printf '%s' "$line" | cut -d'|' -f6)"
  if [ "$iface" != "-" ] && [ -n "$iface" ]; then echo "$iface"; return; fi
  iface="$(printf '%s\n' "$all" | awk -F'|' -v ns="$ns" '$1=="scoped" && $6==ns && $3!="-" {print $3; exit}')"
  if [ -n "$iface" ]; then echo "$iface"; return; fi
  first="${ns%%,*}"
  via="$(route_iface_for "$first")"
  case "$via" in utun*|ppp*|ipsec*|tun*|tap*) echo "$via"; return ;; esac
  # Туннели без собственного резолвера (ни в одном резолвере их iface нет).
  while IFS= read -r t; do
    [ -z "$t" ] && continue
    owned="$(printf '%s\n' "$all" | awk -F'|' -v t="$t" '$3==t{print "y"; exit}')"
    if [ -z "$owned" ]; then unowned="$t"; n=$((n + 1)); fi
  done <<< "$tunnels"
  if [ "$n" -eq 1 ]; then echo "~$unowned"; return; fi
  echo "-"
}

client_fix_hint() {
  # Как убрать конкретный вид наложения в известном клиенте. $1 — приложение, $2 — dns|route|proxy.
  local app kind="$2"
  app="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$kind:$app" in
    dns:*pritunl*|dns:*openvpn*|dns:*tunnelblick*|dns:*viscosity*)
      tx "disable taking DNS servers from this VPN in its profile (OpenVPN: pull-filter ignore \"dhcp-option DNS\"), or ask its admin to push DNS only for its own domains" "отключить в его профиле приём DNS-серверов от VPN (OpenVPN: pull-filter ignore \"dhcp-option DNS\") или попросить админа выдавать DNS только для своих доменов" ;;
    dns:*wireguard*) tx "remove the DNS = line from the [Interface] section of the tunnel" "убрать строку DNS = из секции [Interface] туннеля" ;;
    dns:*tailscale*) tx "tailscale set --accept-dns=false" "tailscale set --accept-dns=false" ;;
    dns:*happ*|dns:*v2raytun*|dns:*hiddify*|dns:*clash*|dns:*xray*|dns:*sing-box*|dns:*shadowrocket*)
      tx "turn off DNS interception / fake-ip in the client or add a direct DNS rule for the domain" "выключить в клиенте перехват DNS / fake-ip или добавить для домена правило DNS direct" ;;
    route:*happ*|route:*v2raytun*|route:*hiddify*|route:*clash*|route:*xray*|route:*sing-box*|route:*shadowrocket*|proxy:*)
      tx "add a direct rule for the domain and the private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) in the client routing" "добавить в маршрутизации клиента правило direct для домена и частных сетей (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)" ;;
    route:*)
      tx "exclude this network from the tunnel (split tunneling) or stop sending all traffic through it" "исключить эту сеть из туннеля (split tunneling) или не заворачивать в него весь трафик" ;;
    *) tx "configure split tunneling / split DNS in it only for its own networks" "настроить в нём split tunneling / split DNS только для его сетей" ;;
  esac
}

nameservers_answer_ok() {
  # nameservers_answer_ok "ns1,ns2" -> печатает ok, если хоть один из них вернул ответ на домен.
  local ns
  for ns in $(printf '%s' "$1" | tr ',' ' '); do
    if awk -F'\t' -v s="server=$ns;" '$2=="resolver"&&$3=="dns_server_probe"&&index($4, s)==1&&$4 ~ /result=ok/{f=1} END{exit !f}' "$FACTS_FILE"; then
      echo ok
      return 0
    fi
  done
}

tunnel_label() {
  # Короткое имя стороны для сообщений: «Pritunl (utun6)», иначе «процесс (utun6)» или просто «utun6».
  local ifc="$1" owner name
  owner="$(utun_owner_of "$ifc")"
  name="$(printf '%s' "$owner" | sed -n 's/.*\[\([^]]*\)\]$/\1/p')"
  [ -n "$name" ] || name="$(printf '%s' "$owner" | awk '{print $1}')"
  if [ -n "$name" ]; then printf '%s (%s)' "$name" "$ifc"; else printf '%s' "$ifc"; fi
}

run_tunnel_arbitration() {
  # Опись туннелей/прокси и роль каждого для проверяемого домена:
  # needed — через него домен резолвится и/или идёт трафик к адресу;
  # conflict — перехватывает DNS/маршрут/трафик браузера, предназначенный нужному;
  # neutral — на этот домен не влияет. Вызывается в конце run_tunnel_overlay_check.
  local domain="$1" target_ip="$2" target_iface="$3" resolvers tunnels t ip routes full eff eff_iface eff_ns eff_order
  local eff_ok=no line r_iface r_ns r_order r_ok role reason app probable="" needed="" conflict_found=no
  local needed_label conflict_label hint fixes="" internal=no proxy_owner

  resolvers="$(printf '%s\n' "${SCUTIL_DNS_RAW:-}" | parse_scutil_resolvers)"
  tunnels="$(awk -F'\t' '$2=="route"&&$3=="utun_iface"&&$4 !~ /;ip=none;/{v=$4; sub(/^iface=/,"",v); sub(/;.*/,"",v); print v}' "$FACTS_FILE" | sort -u)"
  if { [ -n "$target_ip" ] && ip_is_private "$target_ip"; } || has_fact external internal_domain_expected yes; then
    internal=yes
  fi

  echo -e "\n>> TUNNEL_ARBITRATION ($domain)" >> "$OUT"
  # DNS: какой резолвер реально обслуживает домен и кому он принадлежит.
  eff="$(printf '%s\n' "$resolvers" | effective_resolver_for "$domain")"
  if [ -n "$eff" ]; then
    eff_iface="$(attribute_resolver_iface "$eff" "$resolvers" "$tunnels")"
    eff_ns="$(printf '%s' "$eff" | cut -d'|' -f6)"
    eff_order="$(printf '%s' "$eff" | cut -d'|' -f4)"
    [ "$(nameservers_answer_ok "$eff_ns")" = "ok" ] && eff_ok=yes
    echo "effective_resolver=#$(printf '%s' "$eff" | cut -d'|' -f2) ns=$eff_ns order=$eff_order owner=$eff_iface answers_domain=$eff_ok" >> "$OUT"
    emit_fact overlay effective_resolver "iface=$eff_iface;ns=$eff_ns;order=$eff_order;ok=$eff_ok" "scutil --dns"
  fi

  # Нужные туннели: их резолвер знает домен (если домен внутренний) или через них идёт маршрут к адресу.
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    [ "$(printf '%s' "$line" | cut -d'|' -f1)" = "main" ] || continue
    [ "$(printf '%s' "$line" | cut -d'|' -f5)" = "-" ] || continue
    r_ns="$(printf '%s' "$line" | cut -d'|' -f6)"
    r_iface="$(attribute_resolver_iface "$line" "$resolvers" "$tunnels")"
    r_order="$(printf '%s' "$line" | cut -d'|' -f4)"
    r_ok="$(nameservers_answer_ok "$r_ns")"
    echo "resolver ns=$r_ns order=$r_order owner=$r_iface answers_domain=${r_ok:-no}" >> "$OUT"
    if [ "$r_ok" = "ok" ] && [ "$internal" = "yes" ]; then
      case "$r_iface" in
        utun*|~utun*|ppp*|ipsec*|tun*) needed="$needed ${r_iface#\~}" ;;
      esac
    fi
  done <<< "$resolvers"
  if [ "$internal" = "yes" ] && printf '%s' "${target_iface:-}" | grep -q '^utun' && ! has_fact overlay dns_route_mismatch_kind other_tunnel; then
    needed="$needed $target_iface"
  fi
  needed="$(printf '%s\n' $needed | awk 'NF && !seen[$0]++' | tr '\n' ' ' | sed 's/[[:space:]]*$//')"

  # Конфликт 1 (DNS): первым стоит резолвер другого туннеля, и он домен не знает.
  if [ -n "$needed" ] && [ "$eff_ok" = "no" ] && [ -n "${eff_iface:-}" ] && [ "$eff_iface" != "-" ] \
    && ! printf ' %s ' "$needed" | grep -q " ${eff_iface#\~} "; then
    case "${eff_iface#\~}" in
      utun*|ppp*|ipsec*|tun*)
        emit_fact overlay conflict "${eff_iface#\~}|dns|$eff_ns|$eff_order" "scutil --dns order"
        case "$eff_iface" in \~*) probable="$(tx " (the resolver is attributed to this tunnel indirectly: it is the only VPN tunnel without its own DNS)" " (резолвер приписан туннелю косвенно: это единственный VPN-туннель без собственного DNS)")" ;; esac
        ;;
    esac
  fi
  # Конфликт 2 (маршрут): DNS нужного туннеля, а трафик к адресу уходит в другой туннель.
  if has_fact overlay dns_route_mismatch_kind other_tunnel; then
    emit_fact overlay conflict "$target_iface|route|$target_ip|-" "route -n get"
  fi
  # Конфликт 3 (прокси): системный прокси уводит браузеры мимо нужного туннеля.
  if has_fact overlay proxy_tunnel_overlay yes; then
    emit_fact overlay conflict "proxy|proxy|${PROXY_ENDPOINT:-}|-" "scutil --proxy"
  fi

  # Опись: каждая сторона и её роль.
  for t in $tunnels; do
    ip="$(awk -F'\t' -v t="$t" '$2=="route"&&$3=="utun_iface"&&$4 ~ ("^iface=" t ";"){v=$4; sub(/.*;ip=/,"",v); sub(/;.*/,"",v); print v}' "$FACTS_FILE" | tail -1)"
    routes="$(netstat -rn -f inet 2>/dev/null | awk -v t="$t" '$4==t && $1 ~ /^[0-9]|^default$/ {c++} END{print c+0}')"
    full="$(netstat -rn -f inet 2>/dev/null | awk -v t="$t" '$4==t && ($1=="default" || $1=="0/1" || $1=="128.0/1" || $1=="0.0.0.0/1" || $1=="128.0.0.0/1") && $3 !~ /I/ {f=1} END{print (f ? "yes" : "no")}')"
    role=neutral; reason=""
    if awk -F'\t' -v t="$t" '$2=="overlay"&&$3=="conflict"&&index($4, t "|")==1{f=1} END{exit !f}' "$FACTS_FILE"; then
      role=conflict
      reason="$(awk -F'\t' -v t="$t" '$2=="overlay"&&$3=="conflict"&&index($4, t "|")==1{split($4,p,"|"); printf "%s%s", (n++ ? "," : ""), p[2]}' "$FACTS_FILE")"
    elif printf ' %s ' "$needed" | grep -q " $t "; then
      role=needed
    fi
    echo "tunnel $t ip=$ip owner=$(utun_owner_of "$t") routes=$routes full_tunnel=$full role=$role${reason:+ reason=$reason}" >> "$OUT"
    emit_fact overlay tunnel_role "$t|$role|$(utun_owner_of "$t")|$reason" "arbitration"
  done
  if [ -n "${PROXY_ENDPOINT:-}" ]; then
    proxy_owner="$(fact_value overlay system_proxy_owner)"
    if has_fact overlay proxy_tunnel_overlay yes; then role=conflict; reason=proxy; else role=neutral; reason=""; fi
    echo "proxy $PROXY_ENDPOINT owner=$proxy_owner role=$role${reason:+ reason=$reason}" >> "$OUT"
    emit_fact overlay tunnel_role "proxy $PROXY_ENDPOINT|$role|$proxy_owner|$reason" "arbitration"
  fi

  # Итоговая рекомендация: что оставить, что мешает и как это убрать.
  if has_fact overlay conflict; then
    conflict_found=yes
    emit_fact overlay arbitration_conflict yes "arbitration"
  else
    emit_fact overlay arbitration_conflict no "arbitration"
  fi
  echo "needed=${needed:-none} conflict=$conflict_found" >> "$OUT"
  [ "$conflict_found" = "yes" ] || return 0

  needed_label=""
  for t in $needed; do
    needed_label="${needed_label:+$needed_label, }$(tunnel_label "$t")"
  done
  while IFS='|' read -r t kind detail order; do
    [ -z "${t:-}" ] && continue
    if [ "$t" = "proxy" ]; then
      conflict_label="$(tx "system proxy" "системный прокси") $detail"
      app="$(fact_value overlay system_proxy_owner)"
    else
      conflict_label="$(tunnel_label "$t")"
      app="$(utun_owner_of "$t")"
    fi
    hint="$(client_fix_hint "$app" "$kind")"
    case "$kind" in
      dns)
        # Отдельная причина: DNS-наложение раньше никак не объяснялось.
        add_cause "$(tx "Tunnel overlay (DNS): the system resolver asks $detail of $conflict_label$probable first (order $order), and it does not know $domain. The DNS of ${needed_label:-the needed tunnel} knows it but is not reached. Keep: ${needed_label:-the needed tunnel}. $conflict_label: disconnect it while working with $domain, or $hint." "Наложение туннелей (DNS): системный резолвер сначала спрашивает $detail туннеля $conflict_label$probable (order $order), а тот не знает $domain. DNS ${needed_label:-нужного туннеля} домен знает, но до него запрос не доходит. Оставить: ${needed_label:-нужный туннель}. $conflict_label: отключить на время работы с $domain, либо $hint.")"
        ;;
    esac
    fixes="${fixes:+$fixes; }$conflict_label → $hint"
  done < <(awk -F'\t' '$2=="overlay"&&$3=="conflict"{print $4}' "$FACTS_FILE" | awk '!seen[$0]++')
  echo "keep=${needed_label:-n/a}" >> "$OUT"
  echo "fix=$fixes" >> "$OUT"
  emit_fact overlay keep "${needed_label:-}" "arbitration"
  emit_fact overlay fix "$fixes" "arbitration"
}

run_tunnel_overlay_check() {
  # Вызывать после run_e2e_curl_probe: нужны remote_ip и результат прямого пути.
  local domain="$1" probe_domain="${2:-$1}" parsed sel kind phost pport proxy_url endpoint
  local exceptions owner_pid owner_desc listener target_ip target_iface target_owner
  local dns_server dns_iface dns_owner="" owners utun_v4 owners_count overlaps suffix svc_list bypass_cmd
  local direct_verdict pac_url in_exc=no ui pid cmd p

  PROXY_E2E_VERDICT="not_run"
  PROXY_ENDPOINT=""
  PROXY_URL=""
  echo -e "\n>> TUNNEL_OVERLAY" >> "$OUT"

  parsed="$(printf '%s\n' "${SCUTIL_PROXY_RAW:-}" | parse_scutil_proxy)"
  exceptions="$(printf '%s\n' "$parsed" | awk -F'|' '$1=="exception"{print $2}')"
  pac_url="$(printf '%s\n' "$parsed" | awk -F'|' '$1=="pac"{print $2; exit}')"
  sel="$(printf '%s\n' "$parsed" | select_https_proxy)"

  # Владельцы utun: кто какой туннель держит.
  owners="$(run_with_timeout 10 run_sudo lsof -nP 2>/dev/null | parse_utun_owners)"
  utun_v4="$(awk -F'\t' '$2=="route"&&$3=="utun_iface"&&$4 !~ /;ip=none;/{v=$4; sub(/^iface=/,"",v); sub(/;.*/,"",v); print v}' "$FACTS_FILE" | sort -u)"
  if [ -n "$owners" ]; then
    while IFS='|' read -r ui pid cmd; do
      [ -z "${ui:-}" ] && continue
      owner_desc="$(describe_pid "$pid" "$cmd")"
      echo "utun_owner $ui: $owner_desc" >> "$OUT"
      emit_fact overlay utun_owner "$ui|$owner_desc" "lsof utun_control"
    done <<< "$owners"
  else
    echo "utun_owner: $(tx "unknown (lsof gave no utun_control sockets)" "неизвестно (lsof не показал сокеты utun_control)")" >> "$OUT"
  fi
  echo "tunnels_ipv4=$(printf '%s' "$utun_v4" | tr '\n' ' ' | sed 's/[[:space:]]*$//')" >> "$OUT"

  # Несколько одновременных «перехватчиков»: туннели с IPv4 + локальный системный прокси.
  owners_count="$(printf '%s\n' "$utun_v4" | awk 'NF{c++} END{print c+0}')"

  # Системный прокси: адрес, владелец, исключения.
  if [ -n "$sel" ]; then
    kind="$(printf '%s' "$sel" | cut -d'|' -f1)"
    phost="$(printf '%s' "$sel" | cut -d'|' -f2)"
    pport="$(printf '%s' "$sel" | cut -d'|' -f3)"
    endpoint="$phost:$pport"
    PROXY_ENDPOINT="$endpoint"
    if [ "$kind" = "socks" ]; then proxy_url="socks5h://$endpoint"; else proxy_url="http://$endpoint"; fi
    PROXY_URL="$proxy_url"
    owner_desc="$(tx "remote proxy" "удалённый прокси")"
    if proxy_host_is_local "$phost"; then
      owner_desc="$(tx "unknown (nobody found listening on the port)" "неизвестно (слушатель порта не найден)")"
      listener="$(run_sudo lsof -nP -iTCP:"$pport" -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $2 "|" $1; exit}')"
      if [ -n "$listener" ]; then
        owner_pid="${listener%%|*}"
        owner_desc="$(describe_pid "$owner_pid" "${listener#*|}")"
      fi
      owners_count=$((owners_count + 1))
    fi
    emit_fact overlay system_proxy "$kind|$endpoint" "scutil --proxy"
    emit_fact overlay system_proxy_owner "$owner_desc" "lsof LISTEN"
    echo "system_proxy=$kind $endpoint owner=$owner_desc" >> "$OUT"
    echo "proxy_exceptions=$(printf '%s' "$exceptions" | tr '\n' ',' | sed 's/,$//; s/,/, /g')" >> "$OUT"
    if proxy_exception_matches "$domain" "$exceptions" || { [ "$probe_domain" != "$domain" ] && proxy_exception_matches "$probe_domain" "$exceptions"; }; then
      in_exc=yes
    fi
    emit_fact overlay domain_in_proxy_exceptions "$in_exc" "scutil --proxy"
    echo "domain_in_proxy_exceptions=$in_exc" >> "$OUT"
  else
    echo "system_proxy=none" >> "$OUT"
  fi
  [ -n "$pac_url" ] && echo "pac_url=$pac_url" >> "$OUT"
  [ "$owners_count" -gt 1 ] && emit_fact overlay multiple_interceptors "$owners_count" "utun+proxy"
  echo "interceptors_count=$owners_count" >> "$OUT"

  # Куда реально уходит трафик к адресу домена и через какой интерфейс пришёл DNS-ответ.
  target_ip="$(fact_value e2e remote_ip)"
  if [ -z "$target_ip" ] || [ "$target_ip" = "n/a" ]; then
    target_ip="$(system_resolver_ips | awk '{print $1}')"
  fi
  if [ -z "$target_ip" ] || [ "$target_ip" = "-" ]; then
    # Системный резолвер не ответил (например, его перехватил DNS другого туннеля):
    # берём адрес от того DNS-сервера, который домен знает.
    target_ip="$(awk -F'\t' '$2=="resolver"&&$3=="dns_server_probe"&&$4 ~ /result=ok/{v=$4; sub(/.*;ips=/,"",v); sub(/[;,].*/,"",v); if (v != "" && v != "-") {print v; exit}}' "$FACTS_FILE")"
  fi
  if [ -n "$target_ip" ] && [ "$target_ip" != "-" ]; then
    target_iface="$(route_iface_for "$target_ip")"
    target_owner="$(utun_owner_of "${target_iface:-none}")"
    emit_fact overlay target_ip "$target_ip" "e2e/system resolver"
    emit_fact overlay target_route_iface "${target_iface:-unknown}" "route -n get"
    echo "target_ip=$target_ip route_iface=${target_iface:-unknown} owner=${target_owner:-n/a}" >> "$OUT"
  fi
  dns_server="$(awk -F'\t' '$2=="resolver"&&$3=="dns_server_probe"&&$4 ~ /result=ok/{v=$4; sub(/^server=/,"",v); sub(/;.*/,"",v); print v; exit}' "$FACTS_FILE")"
  if [ -n "$dns_server" ]; then
    dns_iface="$(route_iface_for "$dns_server")"
    emit_fact overlay dns_route_iface "${dns_iface:-unknown}" "route -n get"
    echo "dns_server=$dns_server route_iface=${dns_iface:-unknown}" >> "$OUT"
  fi

  # Конфликт маршрутов: внутреннее имя резолвит DNS туннеля X, а трафик уходит не в X.
  if [ -n "${dns_iface:-}" ] && [ -n "${target_iface:-}" ] && printf '%s' "$dns_iface" | grep -q '^utun' \
    && [ "$target_iface" != "$dns_iface" ] && ip_is_private "$target_ip"; then
    emit_fact overlay dns_route_mismatch yes "route -n get"
    echo "dns_route_mismatch=yes" >> "$OUT"
    if printf '%s' "$target_iface" | grep -q '^utun'; then
      emit_fact overlay dns_route_mismatch_kind other_tunnel "route -n get"
      dns_owner="$(utun_owner_of "$dns_iface")"
      add_cause "$(tx "Tunnel overlay: $domain is resolved by the DNS of tunnel $dns_iface${dns_owner:+ ($dns_owner)}, but traffic to $target_ip goes into another tunnel $target_iface${target_owner:+ ($target_owner)}. Disconnect one of the clients or exclude this network from the second tunnel (split tunneling)." "Наложение туннелей: $domain резолвит DNS туннеля $dns_iface${dns_owner:+ ($dns_owner)}, а трафик к $target_ip уходит в другой туннель $target_iface${target_owner:+ ($target_owner)}. Отключите один из клиентов или исключите эту сеть из второго туннеля (split tunneling).")"
    else
      emit_fact overlay dns_route_mismatch_kind no_vpn_route "route -n get"
      add_cause "$(tx "$domain is resolved by the VPN DNS ($dns_iface), but there is no VPN route to $target_ip: traffic goes via $target_iface past the tunnel" "$domain резолвит DNS VPN ($dns_iface), но маршрута в VPN до $target_ip нет: трафик уходит через $target_iface мимо туннеля")"
    fi
  else
    emit_fact overlay dns_route_mismatch no "route -n get"
    echo "dns_route_mismatch=no" >> "$OUT"
  fi

  overlaps="$(netstat -rn -f inet 2>/dev/null | detect_route_overlaps)"
  if [ -n "$overlaps" ]; then
    emit_fact overlay route_overlap yes "netstat -rn -f inet"
    echo "route_overlap=$(printf '%s' "$overlaps" | tr '\n' ' ' | sed 's/[[:space:]]*$//')" >> "$OUT"
  else
    emit_fact overlay route_overlap no "netstat -rn -f inet"
    echo "route_overlap=none" >> "$OUT"
  fi

  # Путь браузера через системный прокси.
  if [ -n "$sel" ] && [ "$in_exc" = "no" ]; then
    run_proxy_e2e_probe "$probe_domain" "$proxy_url"
  elif [ -n "$sel" ]; then
    echo "proxy_probe: skipped=yes reason=domain_in_exceptions" >> "$OUT"
  fi

  direct_verdict="${E2E_VERDICT:-not_run}"
  suffix="$(printf '%s' "$domain" | awk -F. '{ if (NF > 2) print "*." $(NF-1) "." $NF; else print $0 }')"
  svc_list="$(printf '%s' "${PROXY_SERVICES:-}" | head -1)"
  bypass_cmd="networksetup -setproxybypassdomains \"${svc_list:-<$(tx "service" "сервис")>}\""
  while IFS= read -r p; do
    [ -n "$p" ] && bypass_cmd="$bypass_cmd \"$p\""
  done <<< "$exceptions"
  bypass_cmd="$bypass_cmd \"$suffix\""

  if [ -n "$sel" ] && [ "$in_exc" = "no" ] && printf '%s' "${target_iface:-}" | grep -q '^utun'; then
    emit_fact overlay proxy_captures_vpn_target yes "scutil --proxy + route"
  fi

  if [ -z "$sel" ]; then
    if [ -n "$pac_url" ]; then
      add_note "$(tx "Proxy auto-configuration (PAC) is enabled: $pac_url. The browser path depends on the PAC script; the script does not evaluate it. Check manually whether $domain goes DIRECT in it." "Включена автонастройка прокси (PAC): $pac_url. Путь браузера зависит от PAC-скрипта, скрипт его не вычисляет — проверьте вручную, что $domain в нём идёт DIRECT.")"
    fi
  elif [ "$in_exc" = "yes" ]; then
    add_note "$(tx "System proxy $endpoint ($owner_desc) is enabled, but $domain is in its exceptions: browsers go directly" "Включён системный прокси $endpoint ($owner_desc), но $domain в его исключениях — браузеры идут напрямую")"
  elif [ "$PROXY_E2E_VERDICT" = "PASS" ]; then
    add_note "$(tx "Browsers reach $domain through the system proxy $endpoint ($owner_desc): this path works" "Браузеры ходят на $domain через системный прокси $endpoint ($owner_desc) — этот путь работает")"
  elif [ "$direct_verdict" = "PASS" ] && has_fact overlay proxy_captures_vpn_target yes; then
    emit_fact overlay proxy_tunnel_overlay yes "direct PASS + proxy FAIL"
    add_cause "$(tx "Tunnel overlay: $domain ($target_ip) is reachable only through tunnel $target_iface${target_owner:+ ($target_owner)}, but browsers send requests to the system proxy $endpoint ($owner_desc), which takes them past this tunnel. Directly (ping/host/curl) the host opens, through the proxy it does not ($(fact_value overlay proxy_probe_note)). Fix: in the proxy client add a direct rule for the domain ${suffix} (a rule by domain, not only by IP), or add it to the proxy exceptions: $bypass_cmd (the client may overwrite this on reconnect), or turn off the system proxy of that client while working with the VPN." "Наложение туннелей: $domain ($target_ip) доступен только через туннель $target_iface${target_owner:+ ($target_owner)}, но браузеры отправляют запросы в системный прокси $endpoint ($owner_desc), и он уводит их мимо этого туннеля. Напрямую (ping/host/curl) хост открывается, через прокси — нет ($(fact_value overlay proxy_probe_note)). Решение: в клиенте прокси добавить правило direct для домена ${suffix} (правило по домену, а не только по IP), либо внести его в исключения прокси: $bypass_cmd (клиент может перезаписать это при переподключении), либо выключить системный прокси этого клиента на время работы с VPN.")"
  elif [ "$direct_verdict" = "PASS" ]; then
    add_cause "$(tx "System proxy $endpoint ($owner_desc) does not pass https://$domain ($(fact_value overlay proxy_probe_note)), while directly the host works: browsers will not open it. Add the domain to the proxy exceptions or a direct rule in the client: $bypass_cmd" "Системный прокси $endpoint ($owner_desc) не пропускает https://$domain ($(fact_value overlay proxy_probe_note)), а напрямую хост работает — браузеры его не откроют. Добавьте домен в исключения прокси или правило direct в клиенте: $bypass_cmd")"
  else
    add_cause "$(tx "System proxy is enabled: $endpoint ($owner_desc); via the proxy: $PROXY_E2E_VERDICT" "Системный прокси включен: $endpoint ($owner_desc); через прокси: $PROXY_E2E_VERDICT")"
  fi
  echo "proxy_tunnel_overlay=$(has_fact overlay proxy_tunnel_overlay yes && echo yes || echo no)" >> "$OUT"
  run_tunnel_arbitration "$domain" "${target_ip:-}" "${target_iface:-}"
}

proxy_partial_status() {
  tx "TEST PARTIALLY PASSED: the host is reachable directly (ping/host/curl), but not through the system proxy ${PROXY_ENDPOINT:-} used by browsers" "ТЕСТ ЧАСТИЧНО ПРОЙДЕН: напрямую (ping/host/curl) хост доступен, но не через системный прокси ${PROXY_ENDPOINT:-}, которым пользуются браузеры"
}

render_dual_mode_sections() {
  local resolvers_tested a_ok total_fail dominant_failure system_ok
  local dns_ok e2e_ok e2e_resolve e2e_connect e2e_tls e2e_note
  local host_reachable tls_trust_ok human_status

  resolvers_tested="$(awk -F'\t' '$2=="resolver"&&$3=="dns_server_count"{v=$4} END{if(v=="") v=0; print v}' "$FACTS_FILE")"
  a_ok="$(awk -F'\t' '$2=="resolver"&&$3=="dns_server_probe"&&$4 ~ /rr=A;/&&$4 ~ /result=ok/{c++} END{print c+0}' "$FACTS_FILE")"
  # Ожидаемые отказы split-DNS (см. classify_dns_server_failures) не деградируют вердикт.
  total_fail="$(awk -F'\t' '
    $2=="resolver"&&$3=="dns_server_probe_fail"{all=$4}
    $2=="resolver"&&$3=="dns_server_probe_fail_unexpected"{u=$4; has_u=1}
    END{v = has_u ? u : all; if(v=="") v=0; print v}' "$FACTS_FILE")"
  system_ok="$(awk -F'\t' '$2=="resolver"&&$3=="system_resolver_ok"{v=$4} END{if(v=="") v="no"; print v}' "$FACTS_FILE")"
  dominant_failure="$(awk -F'\t' '
    $2=="resolver"&&$3=="dns_server_probe"&&$4 ~ /result=fail/ {
      n=split($4, p, "reason=")
      if (n > 1) {
        r=p[2]
        sub(/;.*/, "", r)
      } else {
        r="UNKNOWN"
      }
      cnt[r]++
    }
    END {
      max=0; best="none";
      for (k in cnt) if (cnt[k] > max) {max=cnt[k]; best=k}
      print best
    }' "$FACTS_FILE")"
  e2e_resolve="$(awk -F'\t' '$2=="e2e"&&$3=="resolve_phase"{v=$4} END{if(v=="") v="not_run"; print v}' "$FACTS_FILE")"
  e2e_connect="$(awk -F'\t' '$2=="e2e"&&$3=="connect_phase"{v=$4} END{if(v=="") v="not_run"; print v}' "$FACTS_FILE")"
  e2e_tls="$(awk -F'\t' '$2=="e2e"&&$3=="tls_phase"{v=$4} END{if(v=="") v="not_run"; print v}' "$FACTS_FILE")"
  e2e_note="$(awk -F'\t' '$2=="e2e"&&$3=="note"{v=$4} END{if(v=="") v="not_run"; print v}' "$FACTS_FILE")"

  if [ "$system_ok" = "yes" ]; then
    if [ "$total_fail" -gt 0 ]; then
      DNS_ONLY_VERDICT="DEGRADED"
    else
      DNS_ONLY_VERDICT="PASS"
    fi
  else
    if has_fact resolver dns_servers_all_fail yes; then
      DNS_ONLY_VERDICT="FAIL"
    else
      DNS_ONLY_VERDICT="DEGRADED"
    fi
  fi

  if [ "$DNS_ONLY_VERDICT" = "PASS" ] || [ "$DNS_ONLY_VERDICT" = "DEGRADED" ]; then
    dns_ok=yes
  else
    dns_ok=no
  fi
  if [ "$E2E_VERDICT" = "PASS" ]; then
    e2e_ok=yes
  else
    e2e_ok=no
  fi
  if [ "$e2e_resolve" = "ok" ] && [ "$e2e_connect" = "ok" ]; then
    host_reachable=yes
  else
    host_reachable=no
  fi
  if [ "$e2e_tls" = "ok" ]; then
    tls_trust_ok=yes
  else
    tls_trust_ok=no
  fi

  if [ "$dns_ok" = "yes" ] && [ "$e2e_ok" = "yes" ]; then
    PRIMARY_CLASSIFICATION="healthy"
    MOST_LIKELY_LAYER="dns"
  elif [ "$dns_ok" = "yes" ] && [ "$host_reachable" = "yes" ] && [ "$tls_trust_ok" = "no" ] && [ "$e2e_note" = "tls_issue" ]; then
    PRIMARY_CLASSIFICATION="tls_certificate_or_trust_issue"
    MOST_LIKELY_LAYER="tls"
  elif [ "$dns_ok" = "yes" ] && [ "$e2e_ok" = "no" ]; then
    PRIMARY_CLASSIFICATION="network_or_tunnel_or_policy_issue"
    MOST_LIKELY_LAYER="tunnel"
  elif [ "$dns_ok" = "no" ] && [ "$e2e_ok" = "no" ]; then
    if [ "$e2e_resolve" = "ok" ] || [ "$e2e_connect" = "ok" ]; then
      PRIMARY_CLASSIFICATION="mixed_resolution_path_issue"
      MOST_LIKELY_LAYER="resolver"
    else
      PRIMARY_CLASSIFICATION="dns_primary_or_mixed_issue"
      MOST_LIKELY_LAYER="dns"
    fi
  else
    PRIMARY_CLASSIFICATION="partial_dns_issue_or_cache_effect"
    MOST_LIKELY_LAYER="dns"
  fi

  # Наложение туннелей уточняет классификацию (см. run_tunnel_overlay_check).
  if [ "$E2E_VERDICT" = "PASS" ] && { [ "${PROXY_E2E_VERDICT:-not_run}" = "FAIL" ] || [ "${PROXY_E2E_VERDICT:-not_run}" = "DEGRADED" ]; }; then
    if has_fact overlay proxy_tunnel_overlay yes; then
      PRIMARY_CLASSIFICATION="tunnel_overlay_proxy_bypasses_vpn"
      MOST_LIKELY_LAYER="overlay"
    else
      PRIMARY_CLASSIFICATION="system_proxy_path_issue"
      MOST_LIKELY_LAYER="proxy"
    fi
  elif [ "$E2E_VERDICT" != "PASS" ] && awk -F'\t' '$2=="overlay"&&$3=="conflict"&&$4 ~ /^[^|]*\|dns\|/{f=1} END{exit !f}' "$FACTS_FILE"; then
    PRIMARY_CLASSIFICATION="tunnel_overlay_dns_conflict"
    MOST_LIKELY_LAYER="overlay"
  elif [ "$E2E_VERDICT" != "PASS" ] && has_fact overlay dns_route_mismatch yes; then
    if has_fact overlay dns_route_mismatch_kind other_tunnel; then
      PRIMARY_CLASSIFICATION="tunnel_overlay_route_conflict"
    else
      PRIMARY_CLASSIFICATION="vpn_route_missing"
    fi
    MOST_LIKELY_LAYER="overlay"
  fi

  if [ "$dominant_failure" = "NXDOMAIN" ] && [ "$e2e_resolve" = "ok" ] && [ "$TEST_DOMAIN_QUERY" != "$TEST_DOMAIN" ]; then
    emit_fact resolver idn_dns_tool_mismatch yes "dual-mode inference"
    add_cause "$(tx "DNS tools returned NXDOMAIN but the e2e resolve succeeded: possible IDN/resolver mismatch (query=$TEST_DOMAIN_QUERY)" "DNS-инструменты дали NXDOMAIN, но e2e resolve успешен: возможен mismatch IDN/резолвера (query=$TEST_DOMAIN_QUERY)")"
  fi

  if [ "$SCOPED_OK_UTUN" -gt 0 ] && [ "$SCOPED_OK_NONUTUN" -eq 0 ]; then
    emit_fact resolver vpn_dns_dependency yes "scutil scoped"
  elif [ "$SCOPED_OK_UTUN" -gt 0 ] && [ "$SCOPED_OK_NONUTUN" -gt 0 ]; then
    emit_fact resolver vpn_dns_dependency no "scutil scoped"
  else
    emit_fact resolver vpn_dns_dependency unknown "scutil scoped"
  fi

  echo -e "\n>> DNS_ONLY_RESULT" >> "$OUT"
  echo "domain=$TEST_DOMAIN" >> "$OUT"
  if [ "$TEST_DOMAIN_QUERY" != "$TEST_DOMAIN" ]; then
    echo "dns_query_domain=$TEST_DOMAIN_QUERY" >> "$OUT"
  fi
  echo "resolvers_tested=$resolvers_tested" >> "$OUT"
  echo "a_ok=$a_ok" >> "$OUT"
  if [ "$system_ok" = "yes" ]; then
    echo "system_resolver_match=yes" >> "$OUT"
  elif [ "$a_ok" -gt 0 ]; then
    echo "system_resolver_match=partial" >> "$OUT"
  else
    echo "system_resolver_match=no" >> "$OUT"
  fi
  echo "dominant_failure_reason=${dominant_failure:-none}" >> "$OUT"
  echo "split_dns_expected_fail=$(awk -F'\t' '$2=="resolver"&&$3=="dns_server_probe_fail_expected"{v=$4} END{if(v=="") v=0; print v}' "$FACTS_FILE")" >> "$OUT"
  echo "scoped_resolvers_tested=$SCOPED_TESTED" >> "$OUT"
  echo "scoped_resolvers_ok=$SCOPED_OK" >> "$OUT"
  echo "scoped_resolvers_fail=$SCOPED_FAIL" >> "$OUT"
  if [ "$EXTERNAL_PROBE_SKIPPED" -eq 1 ]; then
    echo "external_probe_skipped=yes" >> "$OUT"
  else
    echo "external_probe_skipped=no" >> "$OUT"
    echo "external_resolvers_ok=$([ "$EXTERNAL_ANY_OK" -eq 1 ] && echo yes || echo no)" >> "$OUT"
  fi
  echo "cross_resolver_mismatch_count=$(awk -F'\t' '$2=="resolver"&&$3=="cross_mismatch_count"{v=$4} END{if(v=="") v=0; print v}' "$FACTS_FILE")" >> "$OUT"
  echo "best_path=$SCOPED_BEST_PATH" >> "$OUT"
  echo "verdict=$DNS_ONLY_VERDICT" >> "$OUT"

  echo -e "\n>> E2E_RESULT" >> "$OUT"
  echo "url=https://$TEST_DOMAIN" >> "$OUT"
  echo "resolve_phase=$(awk -F'\t' '$2=="e2e"&&$3=="resolve_phase"{v=$4} END{if(v=="") v="not_run"; print v}' "$FACTS_FILE")" >> "$OUT"
  echo "connect_phase=$(awk -F'\t' '$2=="e2e"&&$3=="connect_phase"{v=$4} END{if(v=="") v="not_run"; print v}' "$FACTS_FILE")" >> "$OUT"
  echo "tls_phase=$(awk -F'\t' '$2=="e2e"&&$3=="tls_phase"{v=$4} END{if(v=="") v="not_run"; print v}' "$FACTS_FILE")" >> "$OUT"
  echo "http_phase=$(awk -F'\t' '$2=="e2e"&&$3=="http_phase"{v=$4} END{if(v=="") v="not_run"; print v}' "$FACTS_FILE")" >> "$OUT"
  echo "http_code=$(awk -F'\t' '$2=="e2e"&&$3=="http_code"{v=$4} END{if(v=="") v="n/a"; print v}' "$FACTS_FILE")" >> "$OUT"
  echo "remote_ip=$(awk -F'\t' '$2=="e2e"&&$3=="remote_ip"{v=$4} END{if(v=="") v="n/a"; print v}' "$FACTS_FILE")" >> "$OUT"
  echo "host_reachable=$host_reachable" >> "$OUT"
  echo "tls_trust_ok=$tls_trust_ok" >> "$OUT"
  echo "verdict=$E2E_VERDICT" >> "$OUT"
  echo "note=$(awk -F'\t' '$2=="e2e"&&$3=="note"{v=$4} END{if(v=="") v="not_run"; print v}' "$FACTS_FILE")" >> "$OUT"

  echo -e "\n>> PROXY_E2E_RESULT" >> "$OUT"
  echo "system_proxy=${PROXY_ENDPOINT:-none}" >> "$OUT"
  echo "verdict=${PROXY_E2E_VERDICT:-not_run}" >> "$OUT"
  echo "note=$(fact_value overlay proxy_probe_note not_run)" >> "$OUT"
  echo "proxy_tunnel_overlay=$(has_fact overlay proxy_tunnel_overlay yes && echo yes || echo no)" >> "$OUT"
  echo "dns_route_mismatch=$(fact_value overlay dns_route_mismatch no)" >> "$OUT"

  echo -e "\n>> PRIMARY_CLASSIFICATION" >> "$OUT"
  echo "DNS_ONLY_VERDICT=$DNS_ONLY_VERDICT" >> "$OUT"
  echo "E2E_VERDICT=$E2E_VERDICT" >> "$OUT"
  echo "PROXY_E2E_VERDICT=${PROXY_E2E_VERDICT:-not_run}" >> "$OUT"
  echo "PRIMARY_CLASSIFICATION=$PRIMARY_CLASSIFICATION" >> "$OUT"
  echo "MOST_LIKELY_LAYER=$MOST_LIKELY_LAYER" >> "$OUT"
  if [ "$E2E_VERDICT" = "PASS" ] && { [ "${PROXY_E2E_VERDICT:-not_run}" = "FAIL" ] || [ "${PROXY_E2E_VERDICT:-not_run}" = "DEGRADED" ]; }; then
    human_status="$(proxy_partial_status)"
  elif [ "$DNS_ONLY_VERDICT" = "PASS" ] && [ "$E2E_VERDICT" = "PASS" ]; then
    human_status="$(tx "TEST PASSED: the host is reachable, TLS and HTTP are fine" "ТЕСТ УСПЕШНО ПРОЙДЕН: хост доступен, TLS и HTTP в норме")"
  elif [ "$DNS_ONLY_VERDICT" = "PASS" ] && [ "$host_reachable" = "yes" ] && [ "$tls_trust_ok" = "no" ]; then
    human_status="$(tx "TEST PARTIALLY PASSED: the host is reachable, but the TLS certificate failed the trust check" "ТЕСТ ЧАСТИЧНО ПРОЙДЕН: хост доступен, но TLS сертификат не прошел проверку доверия")"
  else
    human_status="$(tx "TEST FAILED: there are problems with reachability, resolving or TLS" "ТЕСТ НЕ ПРОЙДЕН: есть проблемы с доступностью, резолвингом или TLS")"
  fi
  echo "HUMAN_STATUS=$human_status" >> "$OUT"
}

collect_pf_anchor_rules() {
  # Полный дамп PF по всем анкерам (включая вложенные вида com.apple/<имя>).
  # Обычный `pfctl -s rules` показывает только `anchor "com.apple/*"` и прячет
  # содержимое — именно туда, например, ZapretMac кладёт свой route-to.
  # Формат: строка "anchor=<имя>" (пусто = главный набор), затем nat/rdr и filter-правила.
  local anchors a
  echo "anchor="
  run_sudo pfctl -s nat 2>/dev/null
  run_sudo pfctl -s rules 2>/dev/null
  # Явно добавляем анкеры известных DPI-обходов: на случай, если список анкеров
  # пуст/урезан (старые macOS, нестандартный pf.conf).
  anchors="$({ run_sudo pfctl -s Anchors -v 2>/dev/null | sed 's/^[[:space:]]*//'; printf '%s\n' com.apple/zapret-macos zapret; } | awk 'NF && !seen[$0]++')"
  while IFS= read -r a; do
    [ -z "$a" ] && continue
    echo "anchor=$a"
    run_sudo pfctl -a "$a" -s nat 2>/dev/null
    run_sudo pfctl -a "$a" -s rules 2>/dev/null
  done <<< "$anchors"
}

parse_pf_redirect_rules() {
  # stdin: вывод collect_pf_anchor_rules.
  # stdout: уникальные записи "anchor|kind|target", где kind — route-to|reply-to|dup-to|rdr|divert-to|divert-packet.
  # Такие правила меняют путь пакета в обход таблицы маршрутизации (а значит, и VPN).
  # nat и rdr из Internet Sharing (com.apple.internet-sharing) — штатные, их пропускаем.
  awk '
    function emit(a, k, t,   key) {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", t)
      key = a "|" k "|" t
      if (!(key in seen)) { seen[key] = 1; print key }
    }
    /^anchor=/ { anchor = substr($0, 8); if (anchor == "") anchor = "main"; next }
    anchor ~ /internet-sharing/ { next }
    /^[[:space:]]*rdr[[:space:]]/ && /->/ {
      t = $0
      sub(/.*->[[:space:]]*/, "", t)
      sub(/[[:space:]]+(round-robin|random|source-hash|bitmask|static-port).*$/, "", t)
      emit(anchor, "rdr", t)
      next
    }
    match($0, /(route-to|reply-to|dup-to)[[:space:]]+\([^)]*\)/) {
      s = substr($0, RSTART, RLENGTH)
      k = s; sub(/[[:space:]].*/, "", k)
      t = s; sub(/^[^(]*\(/, "", t); sub(/\)$/, "", t)
      emit(anchor, k, t)
      next
    }
    match($0, /divert-(to|packet)[[:space:]]+[^[:space:]]+([[:space:]]+port[[:space:]]+[^[:space:]]+)?/) {
      s = substr($0, RSTART, RLENGTH)
      k = s; sub(/[[:space:]].*/, "", k)
      t = s; sub(/^[^[:space:]]+[[:space:]]+/, "", t)
      emit(anchor, k, t)
      next
    }
  '
}

dpi_bypass_signatures() {
  # Сигнатуры DPI-обходов для macOS. Поля через TAB (пустое поле = "-"):
  # id, название, launchd ERE, имя процесса ERE (целиком), путь ERE, анкер PF ERE, как остановить.
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    zapretmac 'ZapretMac (Flowseal)' 'io\.github\.flowseal\.zapretmac' 'utunws' 'ZapretMac' '(^|/)zapret-macos$' \
      'sudo "/Library/Application Support/ZapretMac/stop.sh"' \
    zapret 'zapret (bol-van: tpws/dvtws + PF)' '(^|[/.[:space:]])zapret(\.plist)?([[:space:]]|$)' 'tpws|dvtws|nfqws' '^/opt/zapret' '^zapret(/|$)' \
      'sudo /opt/zapret/init.d/macos/zapret stop' \
    spoofdpi "$(tx "SpoofDPI (local HTTP proxy)" "SpoofDPI (локальный HTTP-прокси)")" 'spoofdpi' 'spoofdpi' 'spoofdpi' '-' \
      "$(tx "brew services stop spoofdpi (and turn off the system proxy on 127.0.0.1)" "brew services stop spoofdpi (и выключить системный прокси на 127.0.0.1)")" \
    byedpi "$(tx "ByeDPI (ciadpi, local SOCKS proxy)" "ByeDPI (ciadpi, локальный SOCKS-прокси)")" 'byedpi|ciadpi' 'ciadpi|byedpi' 'byedpi|ciadpi' '-' \
      "$(tx "stop ciadpi/ByeDPI and remove the SOCKS proxy from the network settings" "остановить ciadpi/ByeDPI и убрать SOCKS-прокси из настроек сети")"
}

# Папки внутри ~/Library, в которые шаг 7 не заходит: системные данные Apple
# (com.apple.*) и каталоги под защитой TCC. Конфигов VPN/прокси там нет, а обход
# их содержимого вызывает системные запросы macOS (Apple Music/медиатека,
# Контакты, Календари и т.п.). Сами имена этих папок по-прежнему попадают в вывод.
APP_SCAN_PRUNE_NAMES=('com.apple.*' AddressBook Calendars CallHistoryDB CallHistoryTransactions CloudDocs FaceTime Knowledge Mail Messages MobileSync Safari)

# Ищет пути конфигов VPN/прокси приложений (до 20 совпадений с regex $1) в корнях
# $2... Результат — в глобальных переменных (не через stdout, чтобы не терять их
# в subshell):
#   APP_CONFIG_PATHS  — найденные пути (по одному на строку);
#   APP_SCAN_DENIED   — массив путей, куда macOS не пустила (TCC/права доступа).
APP_CONFIG_PATHS=""
APP_SCAN_DENIED=()
scan_app_config_paths() {
  local pattern="$1"; shift
  local out_file err_file name prune_expr=()
  out_file="$(mktemp "${TMPDIR:-/tmp}/dns_diag_appscan_out.XXXXXX")"
  err_file="$(mktemp "${TMPDIR:-/tmp}/dns_diag_appscan_err.XXXXXX")"
  for name in "${APP_SCAN_PRUNE_NAMES[@]}"; do
    [ "${#prune_expr[@]}" -gt 0 ] && prune_expr+=(-o)
    prune_expr+=(-name "$name")
  done
  find "$@" -maxdepth 3 \( "${prune_expr[@]}" \) -prune -print -o -print >"$out_file" 2>"$err_file" || true
  APP_CONFIG_PATHS="$(grep -Ei "$pattern" "$out_file" | head -20 || true)"
  APP_SCAN_DENIED=()
  # BSD find: "find: /path: ...", GNU find: "find: '/path': ..." или ‘/path’.
  while IFS= read -r name; do
    [ -n "$name" ] && APP_SCAN_DENIED+=("$name")
  done < <(sed -E -n 's/^find: (.*): (Operation not permitted|Permission denied)$/\1/p' "$err_file" \
    | sed -E -e "s/^('|‘)//" -e "s/('|’)\$//" | sort -u)
  rm -f "$out_file" "$err_file"
}

# Имя приложения-терминала для подсказок (TERM_PROGRAM у Terminal.app = Apple_Terminal).
terminal_app_name() {
  case "${TERM_PROGRAM:-}" in
    ""|Apple_Terminal) printf 'Terminal' ;;
    iTerm.app) printf 'iTerm' ;;
    *) printf '%s' "$TERM_PROGRAM" ;;
  esac
}

# Подсказка, как открыть доступ. Скрипт не может отличить «пользователь отказал в
# запросе» от «папка защищена системой и запрос не показывается вовсе» — поэтому
# объясняем оба случая. В обоих macOS сама повторно не спросит.
tcc_recovery_hint() {
  local app bundle="${__CFBundleIdentifier:-}"
  app="$(terminal_app_name)"
  printf '%s' "$(tx "If you denied the prompt earlier, macOS will not ask again. If there was no prompt, the folder is protected by the system. In both cases: System Settings → Privacy & Security → Full Disk Access → enable ${app} and run the script again (to reset past decisions: tccutil reset All${bundle:+ $bundle})" "Если ранее вы отказали в запросе — macOS повторно не спросит. Если запроса не было — папка защищена системой. В обоих случаях: Системные настройки → Конфиденциальность и безопасность → «Полный доступ к диску» → включить ${app} и перезапустить скрипт (сброс прошлых решений: tccutil reset All${bundle:+ $bundle})")"
}

# Фиксирует результат обхода шага 7 в отчёте/фактах и, если macOS не пустила
# в часть папок, помечает отчёт как неполный.
report_app_scan_access() {
  local shown denied_count="${#APP_SCAN_DENIED[@]}"
  echo -e "\n>> APP_CONFIG_SCAN_ACCESS" >> "$OUT"
  if [ "$denied_count" -eq 0 ]; then
    echo "access=ok" >> "$OUT"
    emit_fact coverage app_config_scan complete "find ~/Library,/Applications"
    return 0
  fi
  echo "access=denied denied_count=$denied_count" >> "$OUT"
  printf 'denied: %s\n' "${APP_SCAN_DENIED[@]:0:10}" >> "$OUT"
  [ "$denied_count" -gt 10 ] && echo "$(tx "denied: ... and $((denied_count - 10)) more" "denied: ... и ещё $((denied_count - 10))")" >> "$OUT"
  echo "hint: $(tcc_recovery_hint)" >> "$OUT"
  emit_fact coverage app_config_scan incomplete "find ~/Library,/Applications"
  shown="$(join_by_semicolon "${APP_SCAN_DENIED[@]:0:3}")"
  [ "$denied_count" -gt 3 ] && shown="$(tx "$shown; ... ($denied_count in total)" "$shown; ... (всего $denied_count)")"
  add_coverage_gap "$(tx "Step 7/12 (app configs): macOS denied access to folders: $shown. VPN/proxy configs were not searched in them. $(tcc_recovery_hint)" "Шаг 7/12 (конфиги приложений): macOS не дала доступ к папкам — $shown. Поиск конфигов VPN/прокси в них не выполнен. $(tcc_recovery_hint)")"
}

# Вывод в консоль после шага 7: какие папки недоступны и что с этим делать.
print_app_scan_denied() {
  [ "${#APP_SCAN_DENIED[@]}" -gt 0 ] || return 0
  stop_step_spinner
  # Если только что предлагали выдать доступ — пути уже показаны, не повторяем.
  [ "${APP_SCAN_ACCESS_REQUESTED:-0}" = "1" ] || print_app_scan_denied_paths
  warn "$(tx "The config search is incomplete; this is noted in the report." "Поиск конфигов неполный, это отмечено в отчёте.")"
  [ "${APP_SCAN_ACCESS_REQUESTED:-0}" = "1" ] || info "$(tcc_recovery_hint)"
}

print_app_scan_denied_paths() {
  # Тильда через переменную: в bash 3.2 (macOS) "\~" в замене оставляет обратный слэш.
  local d tilde='~'
  warn "$(tx "macOS denied access to folders (${#APP_SCAN_DENIED[@]}):" "macOS не дала доступ к папкам (${#APP_SCAN_DENIED[@]} шт.):")"
  for d in "${APP_SCAN_DENIED[@]:0:5}"; do
    info "  ${d/#"$HOME"/$tilde}"
  done
  [ "${#APP_SCAN_DENIED[@]}" -gt 5 ] && info "$(tx "  ... and $(( ${#APP_SCAN_DENIED[@]} - 5 )) more (see the report)" "  ... и ещё $(( ${#APP_SCAN_DENIED[@]} - 5 )) (см. отчёт)")"
  return 0
}

# Интерактивно запрашивает доступ к папкам, куда macOS не пустила шаг 7.
# Для таких папок (защищённые системой данные, «Полный доступ к диску») macOS
# не показывает системный диалог и не даёт выдать доступ программно — поэтому
# скрипт сам открывает нужный раздел Системных настроек, ждёт пользователя и
# повторяет поиск. Аргументы — как у scan_app_config_paths.
# Пропускается в неинтерактивном режиме (нет TTY или --yes), чтобы не зависать.
APP_SCAN_ACCESS_REQUESTED=0
# 1 только если «Полный доступ к диску» выдан во время этого запуска: в конце
# напоминаем отключить его обратно.
FDA_GRANTED_NOW=0
request_app_scan_access() {
  local app reply=""
  [ "${#APP_SCAN_DENIED[@]}" -gt 0 ] || return 0
  [ "${FLAG_YES:-0}" = "1" ] && return 0
  [ -t 1 ] || [ "${APP_SCAN_FORCE_INTERACTIVE:-0}" = "1" ] || return 0
  app="$(terminal_app_name)"
  stop_step_spinner
  print_app_scan_denied_paths
  info "$(tx "macOS shows no prompt for these folders: access is granted manually via 'Full Disk Access' for $app." "Для этих папок macOS не показывает запрос — доступ выдаётся вручную: «Полный доступ к диску» для $app.")"
  ask_yes_no "$(tx "Open System Settings and grant access now?" "Открыть Системные настройки и выдать доступ сейчас?")" y || return 0
  APP_SCAN_ACCESS_REQUESTED=1
  open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles" >/dev/null 2>&1 || true
  info "$(tx "1. In the window that opened, enable $app (if it is not listed: '+' > Applications > Utilities > $app)." "1. В открывшемся окне включите $app (если его нет в списке: «+» → Программы → Утилиты → $app).")"
  info "$(tx "2. If macOS offers to quit $app, choose 'Later', otherwise the diagnostics will be interrupted." "2. Если macOS предложит завершить $app — выберите «Позже», иначе диагностика прервётся.")"
  info "$(tx "3. Come back here and press Enter." "3. Вернитесь сюда и нажмите Enter.")"
  # fd 3 — TTY пользователя (см. exec 3</dev/tty в начале); в тестах подменяется.
  printf '  %s›%s %s' "$YELLOW" "$RESET" "$(tx "Press Enter when access is granted (or to continue without it)... " "Нажмите Enter, когда доступ выдан (или чтобы продолжить без него)... ")"
  read -r -u "${APP_SCAN_INPUT_FD:-3}" reply || true
  scan_app_config_paths "$@"
  if [ "${#APP_SCAN_DENIED[@]}" -eq 0 ]; then
    ok "$(tx "Access granted, the config search completed in full." "Доступ получен, поиск конфигов выполнен полностью.")"
    FDA_GRANTED_NOW=1
  else
    warn "$(tx "Access is not active yet. The permission applies after $app is restarted: restart it and run the script again." "Доступ пока не действует. Права применятся после перезапуска $app — перезапустите его и запустите скрипт снова.")"
  fi
}

# После завершения открывает Finder с выделенным файлом отчёта, чтобы его было
# удобно отправить (перетащить в мессенджер/почту). Только в интерактивном
# запуске: без TTY, в CI и с --no-open ничего не делает. При запуске через sudo
# Finder открываем от имени пользователя, иначе `open` под root не попадёт в его сессию.
reveal_report_in_finder() {
  local report="$1"
  [ "${FLAG_NO_OPEN:-0}" = "1" ] && return 0
  [ -n "${CI:-}" ] && return 0
  [ -t 1 ] || [ "${REVEAL_FORCE_INTERACTIVE:-0}" = "1" ] || return 0
  [ -f "$report" ] || return 0
  command -v open >/dev/null 2>&1 || return 0
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    sudo -u "$SUDO_USER" open -R "$report" >/dev/null 2>&1 || return 0
  else
    open -R "$report" >/dev/null 2>&1 || return 0
  fi
  info "$(tx "The report is highlighted in Finder: you can drag it into a messenger or an email." "Отчёт выделен в Finder — его можно перетащить в мессенджер или письмо.")"
}

detect_dpi_bypass() {
  # Ищет DPI-обходы (zapret и аналоги) по совокупности признаков и PF-перенаправления.
  #   $1 — launchd: строки `launchctl list` ("PID<TAB>status<TAB>label") и пути plist
  #   $2 — имена процессов, по одному на строку
  #   $3 — найденные на диске пути установки, по одному на строку
  #   $4 — записи parse_pf_redirect_rules ("anchor|kind|target")
  # Активным считается инструмент с живым процессом, PID в launchd или своим PF-анкером;
  # установленный, но неактивный — только заметка.
  local launchd_text="$1" procs="$2" paths="$3" redirects="$4"
  local id title re_launchd re_proc re_path re_anchor stop
  local ev active redir_rec redir_text any_present=no any_active=no attributed_anchors="" rec r_anchor r_kind r_target
  local unattributed=()

  while IFS=$'\t' read -r id title re_launchd re_proc re_path re_anchor stop; do
    [ -z "$id" ] && continue
    ev=""
    active=no
    redir_rec=""
    if [ "$re_launchd" != "-" ] && printf '%s\n' "$launchd_text" | grep -Eiq "$re_launchd"; then
      ev="${ev:+$ev,}launchd"
      if printf '%s\n' "$launchd_text" | awk -F'\t' '$1 ~ /^[0-9]+$/' | grep -Eiq "$re_launchd"; then
        active=yes
      fi
    fi
    if [ "$re_proc" != "-" ] && printf '%s\n' "$procs" | grep -Eixq "($re_proc)"; then
      ev="${ev:+$ev,}process"
      active=yes
    fi
    if [ "$re_path" != "-" ] && printf '%s\n' "$paths" | grep -Eiq "$re_path"; then
      ev="${ev:+$ev,}path"
    fi
    if [ "$re_anchor" != "-" ] && [ -n "$redirects" ]; then
      redir_rec="$(printf '%s\n' "$redirects" | awk -F'|' -v re="$re_anchor" '$1 ~ re {print; exit}')"
      if [ -n "$redir_rec" ]; then
        ev="${ev:+$ev,}pf_anchor"
        active=yes
        attributed_anchors="${attributed_anchors}${redir_rec%%|*}"$'\n'
      fi
    fi
    [ -z "$ev" ] && continue

    any_present=yes
    redir_text=""
    if [ -n "$redir_rec" ]; then
      IFS='|' read -r r_anchor r_kind r_target <<< "$redir_rec"
      redir_text="$(tx ", PF: $r_kind $r_target in anchor $r_anchor" ", PF: $r_kind $r_target в анкере $r_anchor")"
    fi
    emit_fact interceptor dpi_bypass_tool "id=$id;title=$title;active=$active;evidence=$ev;redirect=${redir_rec:--};stop=$stop" "dpi signatures"
    if [ "$active" = "yes" ]; then
      any_active=yes
      add_cause "$(tx "DPI bypass $title is active (signs: $ev$redir_text): it intercepts outgoing traffic and may send it around the VPN tunnel. Stop it: $stop" "Активен DPI-обход $title (признаки: $ev$redir_text): перехватывает исходящий трафик и может отправлять его мимо VPN-туннеля. Остановить: $stop")"
    else
      add_note "$(tx "DPI bypass $title is installed (signs: $ev) but not active now. If problems appear after it starts, stop it: $stop" "Установлен DPI-обход $title (признаки: $ev), сейчас не активен. Если проблемы появляются после его запуска — остановить: $stop")"
    fi
  done < <(dpi_bypass_signatures)

  emit_fact interceptor dpi_bypass_present "$any_present" "dpi signatures"
  emit_fact interceptor dpi_bypass_active "$any_active" "dpi signatures"

  while IFS= read -r rec; do
    [ -z "$rec" ] && continue
    emit_fact policy pf_traffic_redirect_rule "$rec" "pfctl -a <anchor>"
    if ! printf '%s' "$attributed_anchors" | grep -Fxq "${rec%%|*}"; then
      IFS='|' read -r r_anchor r_kind r_target <<< "$rec"
      unattributed+=("$(tx "$r_kind $r_target in anchor $r_anchor" "$r_kind $r_target в анкере $r_anchor")")
    fi
  done <<< "$redirects"
  if [ -n "$redirects" ]; then
    emit_fact policy pf_traffic_redirect yes "pfctl -a <anchor>"
  else
    emit_fact policy pf_traffic_redirect no "pfctl -a <anchor>"
  fi
  if [ "${#unattributed[@]}" -gt 0 ]; then
    emit_fact policy pf_traffic_redirect_unattributed yes "pfctl -a <anchor>"
    add_cause "$(tx "PF redirects outgoing traffic ($(join_by_semicolon "${unattributed[@]}")): packets may bypass the VPN / routing table" "PF перенаправляет исходящий трафик ($(join_by_semicolon "${unattributed[@]}")): пакеты могут уходить мимо VPN/таблицы маршрутизации")"
  else
    emit_fact policy pf_traffic_redirect_unattributed no "pfctl -a <anchor>"
  fi
}

system_resolver_ips() {
  # IP из последней system_probe (через запятую), пусто если ответа нет.
  awk -F'\t' '$2=="resolver"&&$3=="system_probe"{v=$4} END{
    n = split(v, p, "ips=")
    if (n > 1) { ips = p[2]; sub(/;.*/, "", ips); if (ips != "-") print ips }
  }' "$FACTS_FILE"
}

system_resolver_ips_all_private() {
  # 0, если системный резолвер вернул хотя бы один IP и все они приватные.
  local ips ip
  ips="$(system_resolver_ips)"
  [ -z "$ips" ] && return 1
  for ip in ${ips//,/ }; do
    ip_is_private "$ip" || return 1
  done
  return 0
}

classify_external_probe_for_internal_domain() {
  # Внутренний домен (за VPN) снаружи не существует: NXDOMAIN от 1.1.1.1/8.8.8.8
  # для него ожидаем и не должен превращаться в гипотезу "домен фильтруется снаружи".
  if has_fact external probe_skipped no && has_fact external any_ok no && has_fact external all_timeout no \
    && has_fact resolver system_resolver_ok yes && system_resolver_ips_all_private; then
    emit_fact external internal_domain_expected yes "system resolver private-only + external fail"
    add_note "$(tx "Independent external resolvers do not know $TEST_DOMAIN while the system resolver returns only private addresses ($(system_resolver_ips)): this is an internal domain, so a failure from outside is expected" "Независимые внешние резолверы не знают $TEST_DOMAIN, а системный резолвер отдаёт только приватные адреса ($(system_resolver_ips)) — это внутренний домен, отказ снаружи ожидаем")"
  elif has_fact external probe_skipped no && has_fact external any_ok no && has_fact external all_timeout no \
    && has_fact resolver system_resolver_ok no && configured_dns_ips_all_private; then
    # Системный резолвер не ответил, но один из DNS-серверов системы (обычно VPN)
    # домен знает и отдаёт только приватные адреса: домен внутренний, а проблема —
    # в том, какой DNS спрашивается (см. TUNNEL_ARBITRATION), а не «блокировка снаружи».
    emit_fact external internal_domain_expected yes "configured DNS private-only + external fail"
  else
    emit_fact external internal_domain_expected no "system resolver private-only + external fail"
  fi
}

configured_dns_ips_all_private() {
  # Все адреса, которые вернули DNS-серверы из конфигурации системы, приватные (и такие есть).
  local ips ip
  ips="$(awk -F'\t' '$2=="resolver"&&$3=="dns_server_probe"&&$4 ~ /result=ok/{v=$4; sub(/.*;ips=/,"",v); sub(/;.*/,"",v); gsub(/,/," ",v); print v}' "$FACTS_FILE")"
  [ -n "$(printf '%s' "$ips" | tr -d ' -')" ] || return 1
  for ip in $ips; do
    [ "$ip" = "-" ] && continue
    ip_is_private "$ip" || return 1
  done
  return 0
}

capture_dns_traffic() {
  # Короткий capture DNS/mDNS/LLMNR в отчёт. tcpdump пишет сначала во временный
  # файл: sudo не пересылает SIGTERM от run_with_timeout процессу из той же
  # группы, и без этого tcpdump продолжал дописывать пакеты прямо в $OUT —
  # в чужие секции отчёта. Поэтому запоминаем PID tcpdump и добиваем его явно.
  local secs="${1:-5}" tmp pid body
  tmp="/tmp/dns_diag_tcpdump_${TS_TAG}_$$.txt"
  : > "$tmp"
  # shellcheck disable=SC2016
  run_with_timeout "$secs" run_sudo sh -c 'echo "$$"; exec "$@"' sh \
    tcpdump -l -i any -n '(udp or tcp) and (port 53 or port 5353 or port 5355)' -c 30 > "$tmp" 2>/dev/null || true
  pid="$(head -1 "$tmp")"
  case "$pid" in
    ''|*[!0-9]*) ;;
    *) run_sudo kill "$pid" 2>/dev/null || true ;;
  esac
  body="$(tail -n +2 "$tmp")"
  rm -f "$tmp"
  if [ -n "$body" ]; then
    printf '%s\n' "$body" >> "$OUT"
  else
    echo "$(tx "tcpdump: no DNS/mDNS/LLMNR traffic (or time limit of ${secs}s)" "tcpdump: нет DNS/mDNS/LLMNR трафика (или лимит времени ${secs}с)")" >> "$OUT"
  fi
}

HYPOTHESES=()
add_hypothesis() {
  # Поля: score|layer|symptom|evidence|impact|next_check
  HYPOTHESES+=("$1|$2|$3|$4|$5|$6")
}

confidence_label() {
  local score="$1"
  if [ "$score" -ge 70 ]; then
    echo "HIGH"
  elif [ "$score" -ge 40 ]; then
    echo "MED"
  else
    echo "LOW"
  fi
}

build_hypotheses() {
  local score_resolver=0 score_route=0 score_interceptor=0 score_policy=0 score_external=0 score_dpi=0 score_overlay=0
  local ev_resolver=() ev_route=() ev_interceptor=() ev_policy=() ev_external=() ev_dpi=() ev_overlay=()
  local ov_proxy ov_proxy_owner ov_iface ov_dns_iface ov_count
  local dpi_titles dpi_redirects dpi_stop
  local cross_mismatch_count cross_private_suspect_count
  cross_mismatch_count="$(awk -F'\t' '$2=="resolver"&&$3=="cross_mismatch_count"{v=$4} END{if(v=="") v=0; print v}' "$FACTS_FILE")"
  cross_private_suspect_count="$(awk -F'\t' '$2=="resolver"&&$3=="cross_private_ip_suspect_count"{v=$4} END{if(v=="") v=0; print v}' "$FACTS_FILE")"

  if has_fact resolver nameserver_missing yes; then
    score_resolver=$((score_resolver + 40))
    ev_resolver+=("$(tx "no nameserver found in scutil" "nameserver в scutil не найден")")
  fi
  if has_fact resolver system_resolver_ok no; then
    score_resolver=$((score_resolver + 30))
    ev_resolver+=("$(tx "system resolver does not respond" "системный резолвер не отвечает")")
  fi
  if has_fact resolver dns_servers_all_fail yes; then
    score_resolver=$((score_resolver + 40))
    ev_resolver+=("$(tx "all DNS servers do not respond" "все DNS сервера не отвечают")")
  fi
  if has_fact resolver test_domain_resolver_scope yes; then
    score_resolver=$((score_resolver + 25))
    ev_resolver+=("$(tx "a /etc/resolver scope applies to the domain" "для домена действует /etc/resolver scope")")
  fi
  if has_fact resolver test_domain_hosts_override yes; then
    score_resolver=$((score_resolver + 40))
    ev_resolver+=("$(tx "domain is present in /etc/hosts" "домен присутствует в /etc/hosts")")
  fi
  if has_fact resolver system_resolver_ok yes; then
    score_resolver=$((score_resolver - 25))
    ev_resolver+=("$(tx "counter-evidence: system resolver succeeded" "контрдоказательство: системный резолвер успешен")")
  fi

  if has_fact route default_via_utun yes; then
    score_route=$((score_route + 20))
    ev_route+=("$(tx "default route via utun" "default route через utun")")
  fi
  if has_fact route utun_rfc19818_present yes; then
    score_route=$((score_route + 10))
    ev_route+=("$(tx "utun with an address from 198.18/15 found" "обнаружены utun с адресом из 198.18/15")")
  fi
  if has_fact route active_utun yes; then
    score_route=$((score_route + 20))
    ev_route+=("$(tx "active utun interfaces present" "есть активные utun интерфейсы")")
  fi
  if has_fact resolver system_resolver_ok no && has_fact resolver dns_servers_any_ok yes; then
    score_route=$((score_route + 40))
    ev_route+=("$(tx "DNS servers respond directly but the system resolver fails" "DNS серверы отвечают напрямую, но системный резолвер падает")")
  fi

  if has_fact interceptor local_dns_listener_in_use yes; then
    score_interceptor=$((score_interceptor + 40))
    ev_interceptor+=("$(tx "a local process listens on DNS port 53" "локальный процесс слушает DNS порт 53")")
  fi
  if has_fact interceptor system_proxy_enabled yes; then
    score_interceptor=$((score_interceptor + 20))
    ev_interceptor+=("$(tx "system proxy is enabled" "системный прокси включен")")
  fi
  if has_fact interceptor active_network_extension yes; then
    score_interceptor=$((score_interceptor + 20))
    ev_interceptor+=("$(tx "VPN/filtering network extensions are active" "активны network extension VPN/фильтрации")")
  fi
  if has_fact interceptor local_dns_listener_in_use yes && has_fact resolver system_resolver_ok no; then
    score_interceptor=$((score_interceptor + 40))
    ev_interceptor+=("$(tx "local interceptor coincides with resolver failure" "совпадение локального перехватчика и отказа резолвера")")
  fi

  if has_fact policy pf_enabled yes; then
    score_policy=$((score_policy + 20))
    ev_policy+=("$(tx "PF is enabled" "PF включен")")
  fi
  if has_fact policy pf_block_rules yes; then
    score_policy=$((score_policy + 40))
    ev_policy+=("$(tx "PF block/drop rules present" "есть PF block/drop правила")")
  fi
  if has_fact policy pf_blocks_recent yes; then
    score_policy=$((score_policy + 40))
    ev_policy+=("$(tx "PF block events in the last hour" "есть PF block события за последний час")")
  fi

  if [ "$cross_private_suspect_count" -gt 0 ]; then
    score_interceptor=$((score_interceptor + 45))
    ev_interceptor+=("$(tx "resolver(s) return a private/reserved IP instead of the public consensus ($cross_private_suspect_count)" "резолвер(ы) возвращают приватный/зарезервированный IP вместо публичного консенсуса ($cross_private_suspect_count шт.)")")
  elif [ "$cross_mismatch_count" -gt 0 ]; then
    score_interceptor=$((score_interceptor + 20))
    ev_interceptor+=("$(tx "some resolvers answer with an IP different from the majority ($cross_mismatch_count)" "часть резолверов отвечает IP, отличным от большинства ($cross_mismatch_count шт.)")")
  fi
  if has_fact route cross_mismatch_utun_only yes; then
    score_route=$((score_route + 25))
    ev_route+=("$(tx "answer mismatch is limited to VPN/utun paths" "рассинхронизация ответов ограничена VPN/utun путями")")
  fi
  if has_fact interceptor cross_mismatch_nonutun_only yes; then
    score_interceptor=$((score_interceptor + 25))
    ev_interceptor+=("$(tx "answer mismatch outside the VPN: likely the local network/ISP, not the VPN" "рассинхронизация ответов вне VPN — вероятно локальная сеть/провайдер, не VPN")")
  fi
  if has_fact external probe_skipped no; then
    if has_fact external any_ok no && has_fact external all_timeout no \
      && ! has_fact external internal_domain_expected yes; then
      score_external=$((score_external + 50))
      ev_external+=("$(tx "independent external resolvers (not from the system configuration) do not resolve the domain either" "независимые внешние резолверы (не из конфигурации системы) тоже не резолвят домен")")
    fi
    if has_fact external udp53_blocked_but_doh_ok yes; then
      score_external=$((score_external + 35))
      ev_external+=("$(tx "DNS over UDP:53 to external resolvers fails but DoH (443) works: looks like selective blocking of the DNS port" "DNS по UDP:53 к внешним резолверам не проходит, но DoH (443) работает — похоже на избирательную блокировку DNS-порта")")
    fi
    if has_fact external any_ok yes && has_fact resolver system_resolver_ok no; then
      score_interceptor=$((score_interceptor + 20))
      ev_interceptor+=("$(tx "independent resolvers respond normally but the system resolver does not: the problem is local" "независимые резолверы отвечают нормально, а системный резолвер — нет: проблема локальная")")
    fi
  fi

  # DPI-обход (zapret и аналоги): трафик перехватывается и уходит мимо маршрутизации/VPN.
  if has_fact interceptor dpi_bypass_active yes; then
    dpi_titles="$(awk -F'\t' '$2=="interceptor"&&$3=="dpi_bypass_tool"&&$4 ~ /;active=yes;/ {
      t=$4; sub(/.*;title=/, "", t); sub(/;.*/, "", t); printf "%s%s", (n++ ? ", " : ""), t }' "$FACTS_FILE")"
    score_dpi=$((score_dpi + 50))
    ev_dpi+=("$(tx "DPI bypass is active: ${dpi_titles:-unknown}" "активен DPI-обход: ${dpi_titles:-неизвестный}")")
  fi
  if has_fact policy pf_traffic_redirect yes; then
    dpi_redirects="$(awk -F'\t' -v in_anchor="$(tx "in anchor" "в анкере")" '$2=="policy"&&$3=="pf_traffic_redirect_rule" {
      split($4, p, "|"); printf "%s%s %s %s %s", (n++ ? ", " : ""), p[2], p[3], in_anchor, p[1] }' "$FACTS_FILE")"
    score_dpi=$((score_dpi + 25))
    ev_dpi+=("$(tx "PF redirects outgoing traffic: $dpi_redirects" "PF перенаправляет исходящий трафик: $dpi_redirects")")
  fi
  if [ "$score_dpi" -gt 0 ] && has_fact e2e resolve_phase ok && has_fact e2e connect_phase fail; then
    score_dpi=$((score_dpi + 20))
    ev_dpi+=("$(tx "DNS resolves the domain but the TCP connection cannot be established" "DNS резолвит домен, но TCP-соединение не устанавливается")")
    if system_resolver_ips_all_private; then
      score_dpi=$((score_dpi + 10))
      ev_dpi+=("$(tx "the target address is private ($(system_resolver_ips)): the resource is behind the VPN, while the intercepted traffic goes through the physical interface gateway" "целевой адрес приватный ($(system_resolver_ips)) — ресурс за VPN, а перехваченный трафик уходит через шлюз физического интерфейса")")
    fi
  fi
  [ "$score_dpi" -gt 100 ] && score_dpi=100

  # Наложение туннелей: системный прокси одного клиента и маршруты VPN другого.
  ov_proxy="$(fact_value overlay system_proxy | cut -d'|' -f2)"
  ov_proxy_owner="$(fact_value overlay system_proxy_owner)"
  ov_iface="$(fact_value overlay target_route_iface)"
  ov_dns_iface="$(fact_value overlay dns_route_iface)"
  if has_fact overlay proxy_captures_vpn_target yes; then
    score_overlay=$((score_overlay + 40))
    ev_overlay+=("$(tx "system proxy $ov_proxy (${ov_proxy_owner:-?}) takes browser traffic, while the target address is routed into tunnel $ov_iface" "системный прокси $ov_proxy (${ov_proxy_owner:-?}) забирает трафик браузеров, а целевой адрес маршрутизируется в туннель $ov_iface")")
  fi
  if has_fact e2e verdict PASS && { has_fact overlay proxy_probe_verdict FAIL || has_fact overlay proxy_probe_verdict DEGRADED; }; then
    score_overlay=$((score_overlay + 45))
    ev_overlay+=("$(tx "directly the host opens, through the system proxy it does not ($(fact_value overlay proxy_probe_note))" "напрямую хост открывается, через системный прокси — нет ($(fact_value overlay proxy_probe_note))")")
  fi
  if has_fact overlay dns_route_mismatch yes; then
    score_overlay=$((score_overlay + 50))
    ev_overlay+=("$(tx "the name is resolved by the DNS of tunnel $ov_dns_iface, but traffic to the address goes via $ov_iface" "имя резолвит DNS туннеля $ov_dns_iface, а трафик к адресу уходит через $ov_iface")")
  fi
  if awk -F'\t' '$2=="overlay"&&$3=="conflict"&&$4 ~ /^[^|]*\|dns\|/{f=1} END{exit !f}' "$FACTS_FILE"; then
    score_overlay=$((score_overlay + 60))
    ev_overlay+=("$(tx "the DNS of another tunnel ($(awk -F'\t' '$2=="overlay"&&$3=="conflict"&&$4 ~ /\|dns\|/{split($4,p,"|"); print p[1] " " p[3]; exit}' "$FACTS_FILE")) stands first in the resolver order and does not know the domain, while the needed tunnel's DNS does" "DNS другого туннеля ($(awk -F'\t' '$2=="overlay"&&$3=="conflict"&&$4 ~ /\|dns\|/{split($4,p,"|"); print p[1] " " p[3]; exit}' "$FACTS_FILE")) стоит первым в порядке резолверов и не знает домен, а DNS нужного туннеля знает")")
  fi
  if [ "$score_overlay" -gt 0 ] && has_fact overlay route_overlap yes; then
    score_overlay=$((score_overlay + 15))
    ev_overlay+=("$(tx "identical routes on several interfaces including utun" "одинаковые маршруты на нескольких интерфейсах, включая utun")")
  fi
  if [ "$score_overlay" -gt 0 ] && has_fact overlay multiple_interceptors; then
    ov_count="$(fact_value overlay multiple_interceptors)"
    score_overlay=$((score_overlay + 10))
    ev_overlay+=("$(tx "$ov_count tunnels/proxies are active at the same time" "одновременно активны туннели/прокси: $ov_count шт.")")
  fi
  [ "$score_overlay" -gt 100 ] && score_overlay=100

  if [ "$score_resolver" -gt 0 ]; then
    add_hypothesis "$score_resolver" "resolver" \
      "$(tx "Problem at the DNS configuration/resolver level" "Проблема на уровне DNS конфигурации/резолвера")" \
      "$(join_by_semicolon "${ev_resolver[@]}")" \
      "$(tx "The name may fail to resolve even without explicit network blocks" "Имя может не резолвиться даже без явных сетевых блоков")" \
      "scutil --dns; cat /etc/resolver/*; grep -vE '^(#|$)' /etc/hosts"
  fi
  if [ "$score_route" -gt 0 ]; then
    add_hypothesis "$score_route" "route" \
      "$(tx "DNS routing problem through VPN/utun" "Проблема маршрутизации DNS через VPN/utun")" \
      "$(join_by_semicolon "${ev_route[@]}")" \
      "$(tx "DNS queries may go through an unexpected interface" "DNS запросы могут уходить через неожиданный интерфейс")" \
      "route -n get default; netstat -rn | grep '^default'"
  fi
  if [ "$score_interceptor" -gt 0 ]; then
    add_hypothesis "$score_interceptor" "interceptor" \
      "$(tx "Local interception/modification of DNS traffic" "Локальный перехват/модификация DNS трафика")" \
      "$(join_by_semicolon "${ev_interceptor[@]}")" \
      "$(tx "A local agent may alter DNS/proxy behavior" "Локальный агент может подменять DNS/прокси поведение")" \
      "sudo lsof -nP -iTCP:53 -iUDP:53; systemextensionsctl list"
  fi
  if [ "$score_policy" -gt 0 ]; then
    add_hypothesis "$score_policy" "policy" \
      "$(tx "Filtering policies (PF/firewall) affect DNS" "Политики фильтрации (PF/Firewall) влияют на DNS")" \
      "$(join_by_semicolon "${ev_policy[@]}")" \
      "$(tx "DNS queries may be blocked by OS rules" "DNS запросы могут блокироваться правилами ОС")" \
      "sudo pfctl -sr; sudo log show --predicate 'subsystem == \"com.apple.pf\"' --last 1h"
  fi
  if [ "$score_dpi" -gt 0 ]; then
    dpi_stop="$(awk -F'\t' '$2=="interceptor"&&$3=="dpi_bypass_tool"&&$4 ~ /;active=yes;/ {
      t=$4; sub(/.*;stop=/, "", t); printf "%s%s", (n++ ? "; " : ""), t }' "$FACTS_FILE")"
    add_hypothesis "$score_dpi" "dpi_bypass" \
      "$(tx "A DPI bypass (zapret and similar) intercepts traffic and sends it around the VPN / routing table" "DPI-обход (zapret и аналоги) перехватывает трафик и отправляет его мимо VPN/таблицы маршрутизации")" \
      "$(join_by_semicolon "${ev_dpi[@]}")" \
      "$(tx "TCP 80/443 to resources behind the VPN (and some external ones) hangs until timeout although DNS is fine" "TCP 80/443 к ресурсам за VPN (и часть внешних) зависает до таймаута, хотя DNS в порядке")" \
      "$(tx "${dpi_stop:-sudo pfctl -a '<anchor>' -sr and stop the software that loaded the anchor}; then repeat the test" "${dpi_stop:-sudo pfctl -a '<анкер>' -sr и остановить ПО, загрузившее анкер}; затем повторить тест")"
  fi
  if [ "$score_overlay" -gt 0 ]; then
    add_hypothesis "$score_overlay" "overlay" \
      "$(tx "Tunnel overlay: two VPN/proxy clients compete for the same traffic" "Наложение туннелей: два VPN/прокси-клиента делят один и тот же трафик")" \
      "$(join_by_semicolon "${ev_overlay[@]}")" \
      "$(tx "ping/host work, but the site does not open in the browser (or vice versa)" "ping/host работают, а в браузере сайт не открывается (или наоборот)")" \
      "$(tx "keep: $(fact_value overlay keep n/a); fix: $(fact_value overlay fix "keep only one client connected")" "оставить: $(fact_value overlay keep n/a); исправить: $(fact_value overlay fix "оставить подключённым один клиент")")"
  fi
  if [ "$score_external" -gt 0 ]; then
    add_hypothesis "$score_external" "external" \
      "$(tx "The problem is outside this machine: the domain is filtered/unreachable from outside, not only because of the local VPN/DNS configuration" "Проблема вне этой машины: домен фильтруется/недоступен снаружи, а не только из-за локальной VPN/DNS конфигурации")" \
      "$(join_by_semicolon "${ev_external[@]}")" \
      "$(tx "Local settings may be irrelevant: the problem is on the network/ISP/domain side" "Локальные настройки могут быть ни при чём — проблема на стороне сети/провайдера/самого домена")" \
      "$(tx "check the domain from another device/network; manually: curl -H 'accept: application/dns-json' 'https://cloudflare-dns.com/dns-query?name=<domain>&type=A'" "проверить домен с другого устройства/сети; вручную curl -H 'accept: application/dns-json' 'https://cloudflare-dns.com/dns-query?name=<domain>&type=A'")"
  fi
}

render_evidence_sections() {
  local elapsed now sorted score layer symptom evidence impact next confidence rank=0
  now="$(date +%s)"
  elapsed=$((now - RUN_START_EPOCH))
  if [ "$elapsed" -gt "$TIME_BUDGET_SEC" ]; then
    emit_fact runtime budget_exceeded yes "time_guard"
  fi

  build_hypotheses

  echo -e "\n>> EXEC_SUMMARY" >> "$OUT"
  echo "runtime_sec=$elapsed budget_sec=$TIME_BUDGET_SEC facts_file=$FACTS_FILE" >> "$OUT"
  if [ "${#HYPOTHESES[@]}" -eq 0 ]; then
    echo "No high-signal hypotheses from collected evidence." >> "$OUT"
  else
    sorted="$(printf '%s\n' "${HYPOTHESES[@]}" | sort -t'|' -k1,1nr | head -3)"
    while IFS='|' read -r score layer symptom evidence impact next; do
      [ -z "$score" ] && continue
      rank=$((rank + 1))
      confidence="$(confidence_label "$score")"
      echo "$rank. [$confidence/$score] $symptom (layer=$layer)" >> "$OUT"
      echo "   evidence: $evidence" >> "$OUT"
      echo "   next: $next" >> "$OUT"
    done <<< "$sorted"
  fi

  echo -e "\n>> EVIDENCE_MATRIX" >> "$OUT"
  echo "Symptom | Evidence | Layer | Confidence | Impact | Next check" >> "$OUT"
  if [ "${#HYPOTHESES[@]}" -eq 0 ]; then
    echo "none | no hypothesis | none | LOW/0 | n/a | collect more data" >> "$OUT"
  else
    sorted="$(printf '%s\n' "${HYPOTHESES[@]}" | sort -t'|' -k1,1nr)"
    while IFS='|' read -r score layer symptom evidence impact next; do
      [ -z "$score" ] && continue
      confidence="$(confidence_label "$score")"
      echo "$symptom | $evidence | $layer | $confidence/$score | $impact | $next" >> "$OUT"
    done <<< "$sorted"
  fi
}

parse_ifconfig_ips() {
  # Извлекает IPv4 и IPv6 адреса всех активных (UP+RUNNING) интерфейсов кроме lo0.
  # Формат вывода (TSV): iface \t ipv4_csv \t ipv6_global_csv \t ipv6_linklocal_csv
  awk '
    function flush_iface() {
      if (iface == "" || iface == "lo0" || !active) return
      if (v4 == "" && v6g == "" && v6l == "") return
      print iface "\t" (v4 == "" ? "none" : v4) "\t" (v6g == "" ? "none" : v6g) "\t" (v6l == "" ? "none" : v6l)
    }
    /^[[:alnum:]_.-]+:/ {
      flush_iface()
      iface = $1
      sub(/:.*/, "", iface)
      active = ($0 ~ /UP/ && $0 ~ /RUNNING/) ? 1 : 0
      v4 = ""; v6g = ""; v6l = ""
      next
    }
    active && /^[[:space:]]*inet / {
      ip = $2
      if (ip != "") v4 = (v4 == "" ? ip : v4 "," ip)
    }
    active && /^[[:space:]]*inet6 / {
      ip = $2
      sub(/%.*/, "", ip)
      if (ip != "") {
        if (tolower(ip) ~ /^fe80:/) v6l = (v6l == "" ? ip : v6l "," ip)
        else v6g = (v6g == "" ? ip : v6g "," ip)
      }
    }
    END { flush_iface() }
  '
}

ip_is_apipa() {
  case "${1:-}" in
    169.254.*) return 0 ;;
    *) return 1 ;;
  esac
}

extract_valid_ip() {
  # Извлекает валидный IPv4 или IPv6 из ответа сервиса определения внешнего IP:
  # поддерживает plain-text ("1.2.3.4"), JSON-строку ("\"1.2.3.4\"") и trace ("ip=1.2.3.4").
  local raw="${1:-}" cand=""
  if [ -z "$raw" ] && [ ! -t 0 ]; then
    raw="$(cat)"
  fi
  if printf '%s' "$raw" | grep -Eiq '<html|<!doctype|<head|<body'; then
    return 1
  fi
  cand="$(printf '%s\n' "$raw" | awk -F'=' '$1=="ip"{print $2; exit}')"
  if [ -z "$cand" ]; then
    cand="$(printf '%s\n' "$raw" | tr -d '\r"' | awk 'NF{print $1; exit}')"
  else
    cand="$(printf '%s' "$cand" | tr -d '\r" \t')"
  fi
  [ -n "$cand" ] || return 1
  if printf '%s\n' "$cand" | awk -F'.' 'NF==4 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ && $1+0<=255 && $2+0<=255 && $3+0<=255 && $4+0<=255 {ok=1} END{exit !ok}'; then
    printf '%s\n' "$cand"
    return 0
  fi
  if printf '%s\n' "$cand" | awk 'length($0) >= 2 && length($0) <= 45 && $0 ~ /^[0-9a-fA-F:]+$/ {c=$0; if (gsub(/:/, ":", c) >= 2) ok=1} END{exit !ok}'; then
    printf '%s\n' "$cand"
    return 0
  fi
  return 1
}

external_ip_fetch_url() {
  local url="$1" proxy_url="${2:-}"
  if [ -n "$proxy_url" ]; then
    curl -sS --proxy "$proxy_url" --connect-timeout 2 --max-time 3 -A "curl/8.0" "$url" 2>&1
  else
    curl -sS --noproxy '*' --connect-timeout 2 --max-time 3 -A "curl/8.0" "$url" 2>&1
  fi
}

probe_external_ip_pool() {
  # Перебирает URL пула до первого валидного IP.
  local pool="$1" proxy_url="$2"
  shift 2
  local url raw ip reason found_ip="none" found_url="none" ec
  for url in "$@"; do
    raw="$(external_ip_fetch_url "$url" "$proxy_url")"
    ec=$?
    if [ "$ec" -eq 0 ] && ip="$(extract_valid_ip "$raw")"; then
      printf 'attempt|%s|%s|ok|%s\n' "$pool" "$url" "$ip"
      found_ip="$ip"
      found_url="$url"
      break
    fi
    if [ "$ec" -ne 0 ]; then
      reason="curl_exit_${ec}"
    elif [ -z "$raw" ]; then
      reason="empty_response"
    else
      reason="invalid_ip_response"
    fi
    printf 'attempt|%s|%s|fail|%s\n' "$pool" "$url" "$reason"
  done
  printf 'result|%s|%s|%s\n' "$pool" "$found_ip" "$found_url"
}

run_external_ip_probes() {
  # Определяет внешний (публичный) IP устройства через российский и глобальный пулы
  # (напрямую, а если включён системный прокси — дополнительно через прокси).
  local ru_urls global_urls out_ru out_gl ru_ip ru_src gl_ip gl_src
  local out_pru out_pgl pru_ip pru_src pgl_ip pgl_src direct_ref proxy_ref
  local kind pool url status detail

  echo -e "\n>> EXTERNAL_IP" >> "$OUT"
  if [ "${FLAG_NO_EXTERNAL_DNS:-0}" = "1" ]; then
    echo "skipped=yes reason=disabled_by_flag" >> "$OUT"
    emit_fact ip external_ip_skipped yes "disabled_by_flag(--no-external-dns)"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "skipped=yes reason=curl_missing" >> "$OUT"
    emit_fact ip external_ip_skipped yes "curl_missing"
    return 0
  fi
  emit_fact ip external_ip_skipped no "enabled"

  ru_urls=(
    "https://yandex.ru/internet/api/v0/ip"
    "https://2ip.ru"
    "https://ip.beget.ru"
    "https://ip.mail.ru"
  )
  global_urls=(
    "https://1.1.1.1/cdn-cgi/trace"
    "https://api.ipify.org"
    "https://ifconfig.me/ip"
    "https://icanhazip.com"
  )

  out_ru="$(probe_external_ip_pool ru "" "${ru_urls[@]}")"
  out_gl="$(probe_external_ip_pool global "" "${global_urls[@]}")"

  while IFS='|' read -r kind pool url status detail; do
    [ "$kind" = "attempt" ] && echo "probe mode=direct pool=$pool url=$url status=$status detail=$detail" >> "$OUT"
  done <<< "$out_ru"
  while IFS='|' read -r kind pool url status detail; do
    [ "$kind" = "attempt" ] && echo "probe mode=direct pool=$pool url=$url status=$status detail=$detail" >> "$OUT"
  done <<< "$out_gl"

  ru_ip="$(printf '%s\n' "$out_ru" | awk -F'|' '$1=="result"{print $3; exit}')"
  ru_src="$(printf '%s\n' "$out_ru" | awk -F'|' '$1=="result"{print $4; exit}')"
  gl_ip="$(printf '%s\n' "$out_gl" | awk -F'|' '$1=="result"{print $3; exit}')"
  gl_src="$(printf '%s\n' "$out_gl" | awk -F'|' '$1=="result"{print $4; exit}')"
  ru_ip="${ru_ip:-none}"; ru_src="${ru_src:-none}"
  gl_ip="${gl_ip:-none}"; gl_src="${gl_src:-none}"

  echo "direct_ru_ip=$ru_ip source=$ru_src" >> "$OUT"
  echo "direct_global_ip=$gl_ip source=$gl_src" >> "$OUT"
  emit_fact ip external_direct_ru "$ru_ip" "$ru_src"
  emit_fact ip external_direct_global "$gl_ip" "$gl_src"

  if [ "$ru_ip" != "none" ] && [ "$gl_ip" != "none" ]; then
    if [ "$ru_ip" != "$gl_ip" ]; then
      echo "direct_split=yes" >> "$OUT"
      emit_fact ip external_direct_split yes "ru=$ru_ip;global=$gl_ip"
      add_note "$(tx "External IP differs between Russian ($ru_ip) and global ($gl_ip) services: split routing / VPN is active" "Внешний IP различается для российских ($ru_ip) и глобальных ($gl_ip) сервисов: работает split-маршрутизация / VPN")"
    else
      echo "direct_split=no" >> "$OUT"
      emit_fact ip external_direct_split no "ru=$ru_ip;global=$gl_ip"
    fi
  else
    echo "direct_split=unknown" >> "$OUT"
  fi

  if [ -n "${PROXY_URL:-}" ]; then
    out_pru="$(probe_external_ip_pool ru "$PROXY_URL" "${ru_urls[@]}")"
    out_pgl="$(probe_external_ip_pool global "$PROXY_URL" "${global_urls[@]}")"
    while IFS='|' read -r kind pool url status detail; do
      [ "$kind" = "attempt" ] && echo "probe mode=proxy pool=$pool url=$url status=$status detail=$detail" >> "$OUT"
    done <<< "$out_pru"
    while IFS='|' read -r kind pool url status detail; do
      [ "$kind" = "attempt" ] && echo "probe mode=proxy pool=$pool url=$url status=$status detail=$detail" >> "$OUT"
    done <<< "$out_pgl"
    pru_ip="$(printf '%s\n' "$out_pru" | awk -F'|' '$1=="result"{print $3; exit}')"
    pru_src="$(printf '%s\n' "$out_pru" | awk -F'|' '$1=="result"{print $4; exit}')"
    pgl_ip="$(printf '%s\n' "$out_pgl" | awk -F'|' '$1=="result"{print $3; exit}')"
    pgl_src="$(printf '%s\n' "$out_pgl" | awk -F'|' '$1=="result"{print $4; exit}')"
    pru_ip="${pru_ip:-none}"; pru_src="${pru_src:-none}"
    pgl_ip="${pgl_ip:-none}"; pgl_src="${pgl_src:-none}"

    echo "proxy_endpoint=${PROXY_ENDPOINT:-$PROXY_URL}" >> "$OUT"
    echo "proxy_ru_ip=$pru_ip source=$pru_src" >> "$OUT"
    echo "proxy_global_ip=$pgl_ip source=$pgl_src" >> "$OUT"
    emit_fact ip external_proxy_ru "$pru_ip" "$pru_src"
    emit_fact ip external_proxy_global "$pgl_ip" "$pgl_src"

    direct_ref="$gl_ip"; [ "$direct_ref" = "none" ] && direct_ref="$ru_ip"
    proxy_ref="$pgl_ip"; [ "$proxy_ref" = "none" ] && proxy_ref="$pru_ip"
    if [ "$direct_ref" != "none" ] && [ "$proxy_ref" != "none" ]; then
      if [ "$direct_ref" != "$proxy_ref" ]; then
        echo "proxy_differs_from_direct=yes" >> "$OUT"
        emit_fact ip external_proxy_differs yes "direct=$direct_ref;proxy=$proxy_ref"
        add_note "$(tx "External IP via system proxy ${PROXY_ENDPOINT:-$PROXY_URL} ($proxy_ref) differs from direct ($direct_ref): browsers exit through a different address" "Внешний IP через системный прокси ${PROXY_ENDPOINT:-$PROXY_URL} ($proxy_ref) отличается от прямого ($direct_ref): браузеры выходят с другого адреса")"
      else
        echo "proxy_differs_from_direct=no" >> "$OUT"
        emit_fact ip external_proxy_differs no "direct=$direct_ref;proxy=$proxy_ref"
      fi
    else
      echo "proxy_differs_from_direct=unknown" >> "$OUT"
    fi
  fi
}

print_device_ips() {
  local def_if if_rows row ui v4 v6g v6l tag addr_str
  local ext_skipped ru_ip gl_ip pru_ip pgl_ip
  def_if="$(fact_value route default_interface)"
  title "$(tx "Device IP addresses" "IP-адреса устройства")"

  if_rows="$(awk -F'\t' '$2=="ip"&&$3=="iface_addr"{print $4}' "$FACTS_FILE")"
  if [ -n "$if_rows" ]; then
    while IFS= read -r row; do
      [ -z "$row" ] && continue
      ui="$(printf '%s' "$row" | sed -n 's/^iface=\([^;]*\);.*/\1/p')"
      v4="$(printf '%s' "$row" | sed -n 's/.*;ipv4=\([^;]*\);.*/\1/p')"
      v6g="$(printf '%s' "$row" | sed -n 's/.*;ipv6=\([^;]*\);.*/\1/p')"
      v6l="$(printf '%s' "$row" | sed -n 's/.*;ipv6_ll=\([^;]*\)$/\1/p')"
      # В краткой сводке пропускаем служебные интерфейсы без IPv4 и без глобального IPv6 (только fe80::),
      # кроме интерфейса маршрута по умолчанию.
      if [ "$v4" = "none" ] && [ "$v6g" = "none" ] && [ "$ui" != "$def_if" ]; then
        continue
      fi
      addr_str=""
      [ "$v4" != "none" ] && addr_str="$v4"
      if [ "$v6g" != "none" ]; then
        addr_str="${addr_str:+$addr_str, }$v6g"
      elif [ -z "$addr_str" ] && [ "$v6l" != "none" ]; then
        addr_str="$v6l"
      fi
      tag=""
      if [ "$ui" = "$def_if" ]; then
        tag="$(tx " (default route)" " (маршрут по умолчанию)")"
      elif printf '%s' "$ui" | grep -q '^utun'; then
        tag="$(tx " (tunnel)" " (туннель)")"
      fi
      info "$(tx "Local" "Локальный") $ui$tag: ${addr_str:-none}"
    done <<< "$if_rows"
  else
    info "$(tx "Local interface IPs: not detected" "Локальные IP интерфейсов: не определены")"
  fi

  ext_skipped="$(fact_value ip external_ip_skipped)"
  if [ "$ext_skipped" = "yes" ]; then
    info "$(tx "External IP: skipped (--no-external-dns or curl unavailable)" "Внешний IP: пропущено (--no-external-dns или нет curl)")"
    return 0
  fi

  ru_ip="$(fact_value ip external_direct_ru)"
  gl_ip="$(fact_value ip external_direct_global)"
  ru_ip="${ru_ip:-none}"; gl_ip="${gl_ip:-none}"
  if [ "$ru_ip" != "none" ] && [ "$gl_ip" != "none" ]; then
    if [ "$ru_ip" = "$gl_ip" ]; then
      info "$(tx "External (direct, RU & global): $gl_ip" "Внешний (напрямую, РФ и глобальный): $gl_ip")"
    else
      info "$(tx "External (direct, RU / global): $ru_ip / $gl_ip (differ — split routing)" "Внешний (напрямую, РФ / глобальный): $ru_ip / $gl_ip (различаются — split-маршрутизация)")"
    fi
  elif [ "$ru_ip" != "none" ] || [ "$gl_ip" != "none" ]; then
    info "$(tx "External (direct, RU / global): $ru_ip / $gl_ip" "Внешний (напрямую, РФ / глобальный): $ru_ip / $gl_ip")"
  else
    warn "$(tx "External (direct): unavailable from both Russian and global services" "Внешний (напрямую): не удалось определить ни через российские, ни через глобальные сервисы")"
  fi

  if [ -n "${PROXY_ENDPOINT:-}" ]; then
    pru_ip="$(fact_value ip external_proxy_ru)"
    pgl_ip="$(fact_value ip external_proxy_global)"
    pru_ip="${pru_ip:-none}"; pgl_ip="${pgl_ip:-none}"
    if [ "$pru_ip" != "none" ] && [ "$pgl_ip" != "none" ] && [ "$pru_ip" = "$pgl_ip" ]; then
      info "$(tx "External (via proxy $PROXY_ENDPOINT): $pgl_ip" "Внешний (через прокси $PROXY_ENDPOINT): $pgl_ip")"
    else
      info "$(tx "External (via proxy $PROXY_ENDPOINT, RU / global): $pru_ip / $pgl_ip" "Внешний (через прокси $PROXY_ENDPOINT, РФ / глобальный): $pru_ip / $pgl_ip")"
    fi
  fi
}

print_tunnel_roles() {
  # Консольный блок «Туннели и прокси»: роль каждого для проверяемого домена.
  # Показываем, когда сторон больше одной или найден конфликт.
  local roles count name role owner reason why
  roles="$(awk -F'\t' '$2=="overlay"&&$3=="tunnel_role"{print $4}' "$FACTS_FILE")"
  count="$(printf '%s\n' "$roles" | awk 'NF{c++} END{print c+0}')"
  if [ "$count" -lt 2 ] && ! has_fact overlay arbitration_conflict yes; then
    return 0
  fi
  title "$(tx "Tunnels and proxies for $TEST_DOMAIN" "Туннели и прокси для $TEST_DOMAIN")"
  while IFS='|' read -r name role owner reason; do
    [ -z "${name:-}" ] && continue
    why=""
    case "$reason" in
      *dns*) why="$(tx "its DNS is asked first and does not know the domain" "его DNS спрашивается первым и не знает домен")" ;;
      *route*) why="$(tx "takes the traffic to the address" "забирает трафик к адресу")" ;;
      *proxy*) why="$(tx "browsers send requests to it, it takes them past the VPN" "браузеры отправляют запросы в него, он уводит их мимо VPN")" ;;
    esac
    case "$role" in
      needed) ok "$(tx "keep" "оставить"): $name${owner:+ — $owner}" ;;
      conflict) fail "$(tx "conflicts" "мешает"): $name${owner:+ — $owner}${why:+ ($why)}" ;;
      *) info "$(tx "does not affect this domain" "не влияет на этот домен"): $name${owner:+ — $owner}" ;;
    esac
  done <<< "$roles"
}

confirm_report_consent() {
  title "$(tx "Data collected for the diagnostic report" "Какие данные будут собраны в отчёт")"
  info "$(tx "Network settings: DNS, system proxies, routing table, and PF firewall rules" "Сетевые настройки: DNS, системные прокси, таблица маршрутов и правила PF")"
  info "$(tx "Device IP addresses: local interface IPs (IPv4/IPv6, gateway, DHCP) and external public IPs via Russian and global services" "IP-адреса устройства: локальные адреса интерфейсов (IPv4/IPv6, шлюз, DHCP) и внешние публичные IP через российские и глобальные сервисы")"
  info "$(tx "VPN/proxy apps: running processes, launch services, and config folder names (file contents are not read)" "VPN/прокси-приложения: запущенные процессы, службы и имена папок конфигов (содержимое файлов не читается)")"
  info "$(tx "Diagnostics: filtered DNS/NetworkExtension logs and a brief DNS packet capture" "Диагностика: фильтрованные логи DNS/NetworkExtension и краткий захват DNS-пакетов")"
  info "$(tx "The report is saved only locally ($OUT) and is never uploaded automatically. Keep in mind it contains your IP addresses before sharing it." "Отчёт сохраняется только локально ($OUT) и никуда не отправляется автоматически. Учитывайте, что он содержит ваши IP-адреса, прежде чем пересылать его.")"
  if ! ask_yes_no "$(tx "Do you agree to collect these data and create the report?" "Вы согласны на сбор этих данных и создание отчёта?")" y; then
    info "$(tx "Cancelled: no report file was created." "Отменено: файл отчёта не создан.")"
    return 1
  fi
  return 0
}

TEST_DOMAIN=""
if [ -n "$FLAG_DOMAIN" ]; then
  INPUT_DOMAIN_TRIMMED="$(printf '%s' "$FLAG_DOMAIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  if [ -z "$INPUT_DOMAIN_TRIMMED" ] || ! printf '%s' "$INPUT_DOMAIN_TRIMMED" | grep -Eq '^[^.].*\..*[^.]$'; then
    echo "$(tx "Invalid --domain: the name.zone format is required" "Некорректный --domain: требуется формат вида name.zone")" >&2
    exit 2
  fi
  TEST_DOMAIN="$INPUT_DOMAIN_TRIMMED"
fi

title "$(tx "DNS / VPN / Proxy diagnostics for macOS" "Диагностика DNS / VPN / Прокси на macOS")"
info "$(tx "User: ${USER_TAG}" "Пользователь: ${USER_TAG}")"
info "$(tx "Host: ${HOST_TAG}   Script version: ${SCRIPT_VERSION}" "Хост: ${HOST_TAG}   Версия скрипта: ${SCRIPT_VERSION}")"

if ! confirm_report_consent; then
  exit 0
fi

echo "$(tx ">> DNS+VPN/Proxy full diagnostics ($(date))" ">> DNS+VPN/Прокси Диагностика Полная ($(date))")" > "$OUT"
echo -e "\n>> RAW_APPENDIX" >> "$OUT"
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo -e "\n>> PRIVILEGE_NOTICE" >> "$OUT"
  echo "run_mode=non_root; elevated_steps_require_sudo=yes" >> "$OUT"
fi

if [ -z "$TEST_DOMAIN" ]; then
  printf '\n%s?%s %s%s%s\n' "$CYAN" "$RESET" "$BOLD" "$(tx "Domain to check" "Домен для проверки DNS")" "$RESET"
  info "$(tx "Latin or Cyrillic letters, in the name.zone format (for example example.com)." "Латиницей или кириллицей, в формате name.zone (например example.com).")"
  while :; do
    printf '  %s›%s ' "$YELLOW" "$RESET"
    if ! read -r -u 3 INPUT_DOMAIN; then
      fail "$(tx "No terminal for entering the domain. Pass it with --domain=<host>." "Нет терминала для ввода домена. Укажите его флагом --domain=<host>.")" >&2
      exit 2
    fi
    INPUT_DOMAIN_TRIMMED="$(printf '%s' "${INPUT_DOMAIN:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    if [ -z "$INPUT_DOMAIN_TRIMMED" ]; then
      warn "$(tx "No domain entered. Try again." "Домен не введён. Повторите ввод.")"
      continue
    fi
    if ! printf '%s' "$INPUT_DOMAIN_TRIMMED" | grep -Eq '^[^.].*\..*[^.]$'; then
      warn "$(tx "Invalid domain: the name.zone format is required (a single dot without labels is not allowed)." "Некорректный домен: требуется формат вида name.zone (одна точка без меток недопустима).")"
      continue
    fi
    if [ -n "$INPUT_DOMAIN_TRIMMED" ]; then
      TEST_DOMAIN="$INPUT_DOMAIN_TRIMMED"
      break
    fi
  done
fi

# Получаем sudo-сессию до возможной неинтерактивной установки Homebrew.
start_sudo_keepalive

TEST_DOMAIN_QUERY="$TEST_DOMAIN"
IDN_PUNY=""
if printf '%s' "$TEST_DOMAIN" | LC_ALL=C grep -q '[^ -~]'; then
  PYTHON3_BIN=""
  if detect_primary_python3_bin; then
    PYTHON3_BIN="$DETECTED_PYTHON3_BIN"
    IDN_PUNY="$("$PYTHON3_BIN" -c 'import sys; print(sys.argv[1].encode("idna").decode("ascii"))' "$TEST_DOMAIN" 2>/dev/null || true)"
    if [ -n "${IDN_PUNY:-}" ]; then
      TEST_DOMAIN_QUERY="$IDN_PUNY"
      title "$(tx "Non-ASCII (IDN) domain" "Кириллический домен")"
      ok "$(tx "Punycode for DNS queries: $TEST_DOMAIN → $TEST_DOMAIN_QUERY" "Punycode для DNS-запросов: $TEST_DOMAIN → $TEST_DOMAIN_QUERY")"
      emit_fact resolver idn_normalized yes "python3 idna (${PYTHON3_BIN})"
      emit_fact resolver dns_query_domain "$TEST_DOMAIN_QUERY" "idna"
    else
      emit_fact resolver idn_normalized no "python3 idna (${PYTHON3_BIN})"
    fi
  else
    title "$(tx "Non-ASCII (IDN) domain" "Кириллический домен")"
    if [ "$PYTHON3_SKIP_REASON" = "apple_stub_missing_clt" ]; then
      warn "$(tx "python3 is needed, but /usr/bin/python3 is unavailable without Command Line Tools." "Нужен python3, но /usr/bin/python3 недоступен без Command Line Tools.")"
      info "$(tx "Switching to installing Homebrew + python3." "Переходим на установку Homebrew + python3.")"
      emit_fact resolver idn_normalized no "python3 apple stub skipped"
    else
      warn "$(tx "python3 is needed for a non-ASCII domain, but it was not found." "Нужен python3 для кириллического домена, но он не найден.")"
      emit_fact resolver idn_normalized no "python3 missing"
    fi
    AUTO_INSTALL_PYTHON_WITH_BREW=no

    if ! command -v brew >/dev/null 2>&1; then
      if ask_yes_no "$(tx "Install Homebrew and python3?" "Установить Homebrew и python3?")" n \
"$(tx "A non-ASCII domain needs python3 (it converts the domain to punycode), and Homebrew is not installed on this Mac.
The installation is automatic and may take a few minutes." "Для кириллического домена нужен python3 (он переводит домен в punycode), а Homebrew на этом Mac не найден.
Установка идёт автоматически и может занять несколько минут.")"; then
        AUTO_INSTALL_PYTHON_WITH_BREW=yes
        if command -v curl >/dev/null 2>&1; then
          info "$(tx "Installing Homebrew..." "Устанавливаем Homebrew...")"
          if NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"; then
            emit_fact resolver brew_install_attempt success "homebrew install script"
            if [ -x /opt/homebrew/bin/brew ]; then
              eval "$(/opt/homebrew/bin/brew shellenv)"
            elif [ -x /usr/local/bin/brew ]; then
              eval "$(/usr/local/bin/brew shellenv)"
            fi
          else
            emit_fact resolver brew_install_attempt failed "homebrew install script"
          fi
        else
          emit_fact resolver brew_install_attempt unavailable "curl missing"
        fi
      else
        emit_fact resolver brew_install_attempt skipped "user declined"
      fi
    fi

    if command -v brew >/dev/null 2>&1; then
      if [ "$AUTO_INSTALL_PYTHON_WITH_BREW" = "yes" ] || ask_yes_no "$(tx "Install python3 via Homebrew?" "Установить python3 через Homebrew?")" n \
"$(tx "Needed to convert a non-ASCII domain to punycode." "Нужен для перевода кириллического домена в punycode.")"; then
        start_step_spinner "$(tx "Installing python3 via Homebrew" "Устанавливаем python3 через Homebrew")"
        if brew install python >/dev/null 2>&1; then
          stop_step_spinner
          ok "$(tx "python3 installed" "python3 установлен")"
          emit_fact resolver python3_install_attempt success "brew install python"
        else
          stop_step_spinner
          fail "$(tx "Could not install python3 via Homebrew" "Не удалось установить python3 через Homebrew")"
          emit_fact resolver python3_install_attempt failed "brew install python"
        fi
      else
        emit_fact resolver python3_install_attempt skipped "user declined"
      fi
    else
      emit_fact resolver python3_install_attempt unavailable "brew missing"
    fi

    PYTHON3_BIN=""
    if detect_homebrew_python3_bin; then
      PYTHON3_BIN="$DETECTED_PYTHON3_BIN"
      IDN_PUNY="$("$PYTHON3_BIN" -c 'import sys; print(sys.argv[1].encode("idna").decode("ascii"))' "$TEST_DOMAIN" 2>/dev/null || true)"
      if [ -n "${IDN_PUNY:-}" ]; then
        TEST_DOMAIN_QUERY="$IDN_PUNY"
        ok "$(tx "Punycode for DNS queries: $TEST_DOMAIN → $TEST_DOMAIN_QUERY" "Punycode для DNS-запросов: $TEST_DOMAIN → $TEST_DOMAIN_QUERY")"
        emit_fact resolver idn_normalized yes "python3 idna post-install (${PYTHON3_BIN})"
        emit_fact resolver dns_query_domain "$TEST_DOMAIN_QUERY" "idna post-install"
      else
        emit_fact resolver idn_normalized no "python3 idna post-install (${PYTHON3_BIN})"
      fi
    fi

    if [ "$TEST_DOMAIN_QUERY" = "$TEST_DOMAIN" ]; then
      warn "$(tx "Could not convert the domain to punycode automatically." "Автоматически перевести домен в punycode не удалось.")"
      printf '\n%s?%s %s%s%s\n' "$CYAN" "$RESET" "$BOLD" "$(tx "Punycode domain for DNS queries" "Punycode-домен для DNS-запросов")" "$RESET"
      info "$(tx "For example xn--... Press Enter to keep the original domain." "Например xn--... Enter — оставить исходный домен.")"
      printf '  %s›%s ' "$YELLOW" "$RESET"
      read -r -u 3 MANUAL_PUNY || true
      MANUAL_PUNY_TRIMMED="$(printf '%s' "${MANUAL_PUNY:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
      if [ -n "$MANUAL_PUNY_TRIMMED" ]; then
        TEST_DOMAIN_QUERY="$MANUAL_PUNY_TRIMMED"
        emit_fact resolver idn_normalized yes "manual punycode"
        emit_fact resolver dns_query_domain "$TEST_DOMAIN_QUERY" "manual punycode"
        ok "$(tx "Using the manually specified query domain: $TEST_DOMAIN_QUERY" "Используем заданный вручную домен для запросов: $TEST_DOMAIN_QUERY")"
      fi
    fi
  fi
fi

say_step "$(tx "1/12 Collecting DNS settings (scutil)" "1/12 Сбор DNS настроек (scutil)")"
say_step_detail "$(tx "Taking a single snapshot: scutil --dns" "Снимаем единый snapshot: scutil --dns")"
say_step_detail "$(tx "Reading system proxies: scutil --proxy" "Снимаем системные прокси: scutil --proxy")"
say_step_detail "$(tx "Recording basic resolver facts (nameserver_count)" "Фиксируем базовые факты resolver (nameserver_count)")"
# 1. scutil DNS
echo "$(tx ">> scutil --dns (DNS settings)" ">> scutil --dns (DNS настройки)")" >> "$OUT"
SCUTIL_DNS_RAW="$(scutil --dns 2>&1 || true)"
printf '%s\n' "$SCUTIL_DNS_RAW" >> "$OUT"
echo -e "$(tx "\n>> scutil --proxy (proxy)" "\n>> scutil --proxy (прокси)")" >> "$OUT"
SCUTIL_PROXY_RAW="$(scutil --proxy 2>&1 || true)"
printf '%s\n' "$SCUTIL_PROXY_RAW" >> "$OUT"
# Порты локальных системных прокси (127.0.0.1:10809 и т.п.) — их слушателей ищем на шаге 8.
SYSTEM_PROXY_LOCAL_PORTS="$(printf '%s\n' "$SCUTIL_PROXY_RAW" | parse_scutil_proxy | awk -F'|' '($1=="http"||$1=="https"||$1=="socks") && ($2 ~ /^127\./ || $2=="localhost" || $2=="::1"){print $3}' | sort -u)"
PROXY_E2E_VERDICT="not_run"
PROXY_ENDPOINT=""
PROXY_URL=""
PROXY_SERVICES=""
SCUTIL_NS_COUNT="$(printf '%s\n' "$SCUTIL_DNS_RAW" | awk '/nameserver\[[0-9]+\]/{c++} END{print c+0}')"
emit_fact resolver nameserver_count "$SCUTIL_NS_COUNT" "scutil --dns"

say_step "$(tx "2/12 PF: status/anchors/rules" "2/12 PF: статус/анкоры/правила")"
say_step_detail "$(tx "Reading pfctl: info / anchors / rules" "Читаем pfctl: info / anchors / rules")"
say_step_detail "$(tx "Walking all anchors (including com.apple/*): looking for route-to/rdr/divert" "Обходим все анкеры (включая com.apple/*): ищем route-to/rdr/divert")"
say_step_detail "$(tx "Recording whether PF is enabled" "Фиксируем факт: PF включен или нет")"
# 2. PF полный
echo -e "$(tx "\n>> PF: status, anchors, rules" "\n>> PF: статус, анкоры, правила")" >> "$OUT"
run_sudo pfctl -s info >> "$OUT" 2>&1
run_sudo pfctl -s rules >> "$OUT" 2>&1
PF_ANCHOR_RAW="$(collect_pf_anchor_rules)"
PF_REDIRECTS="$(printf '%s\n' "$PF_ANCHOR_RAW" | parse_pf_redirect_rules)"
echo -e "$(tx "\n>> PF_ANCHOR_RULES (nat/rdr + filter per anchor)" "\n>> PF_ANCHOR_RULES (nat/rdr + filter по каждому анкеру)")" >> "$OUT"
printf '%s\n' "$PF_ANCHOR_RAW" >> "$OUT"
echo -e "\n>> PF_TRAFFIC_REDIRECTS (anchor|kind|target)" >> "$OUT"
if [ -n "$PF_REDIRECTS" ]; then
  printf '%s\n' "$PF_REDIRECTS" >> "$OUT"
else
  echo "none" >> "$OUT"
fi
if run_sudo pfctl -s info 2>/dev/null | grep -q "Status: Enabled"; then
  emit_fact policy pf_enabled yes "pfctl -s info"
else
  emit_fact policy pf_enabled no "pfctl -s info"
fi

say_step "$(tx "3/12 VPN/Proxy network extensions" "3/12 Сетевые расширения VPN/Прокси")"
say_step_detail "$(tx "Checking neagent (if available)" "Проверяем neagent (если доступен)")"
say_step_detail "$(tx "Reading systemextensionsctl list" "Снимаем systemextensionsctl list")"
# 3. Сетевые расширения (NetworkExtension)
echo -e "$(tx "\n>> VPN/Proxy network extensions" "\n>> Сетевые расширения VPN/Прокси")" >> "$OUT"
if command -v neagent >/dev/null 2>&1; then
  neagent list >> "$OUT" 2>&1
else
  echo "$(tx "neagent not found, skipping" "neagent не найден, пропуск")" >> "$OUT"
fi
echo -e "$(tx "\n>> systemextensionsctl list" "\n>> systemextensionsctl список")" >> "$OUT"
systemextensionsctl list >> "$OUT" 2>&1

say_step "$(tx "4/12 VPN/Proxy/PF processes" "4/12 Процессы VPN/Прокси/PF")"
say_step_detail "$(tx "Looking for VPN/Proxy/Filter/DPI-bypass processes via pgrep" "Ищем процессы VPN/Proxy/Filter/DPI-обхода через pgrep")"
# 4. ВСЕ процессы VPN/Прокси/PF (расширенный список)
VPN_PROCS="happ|ngate|cryptopro|xray|v2ray|v2rayn|qv2ray|nekoray|sing-box|clash|clashx|clashx-pro|clash-verge|shadowrocket|shadowsocksx|shadowsocksx-ng|shadowsocks|quantumult|surge|loon|stash|kitsunebi|v2box|napsternet|mosdns|dnscrypt-proxy|cloudflared|adguard|nextdns|smartdns|stubby|unbound|coredns|1\\.1\\.1\\.1|outline|wireguard|tailscale|headscale|mullvad|protonvpn|expressvpn|nordvpn|surfshark|pia|privateinternetaccess|ivpn|windscribe|purevpn|vyprvpn|cyberghost|hide\\.me|zenmate|tunnelbear|astrill|hotspotshield|hma|openvpn|viscosity|tunnelblick|shimo|vpntracker|forticlient|paloaltonetworks|globalprotect|pulse|anyconnect|cisco|checkpoint|snx|sophos|sonicwall|zerotier|netbird|privoxy|polipo|3proxy|dante|tinyproxy|squid|mitmproxy|proxifier|proxychains|proxyswitcher|proxynotion|littlesnitch|lulu|tripmode|murus|goodbyedpi|zapret|antizapret|utunws|tpws|dvtws|nfqws|spoofdpi|byedpi|ciadpi|stunnel|obfs4proxy|meek-client|snowflake|tor|psiphon|safing|portmaster|proxynotion|ovpnproxy|unblockpro"
echo -e "$(tx "\n>> VPN/Proxy/PF PROCESSES" "\n>> ПРОЦЕССЫ VPN/Прокси/PF")" >> "$OUT"
# На macOS `pgrep -a` значит "включать предков" и печатает только PID; имя даёт -l.
pgrep -il "$VPN_PROCS|neagent|utun|pfctl|socketfilterfw" >> "$OUT" 2>&1 || true
PROC_NAMES="$(ps -axo comm= 2>/dev/null | awk -F/ '{print $NF}' | sort -u)"

say_step "$(tx "5/12 Launch services" "5/12 Службы запуска")"
say_step_detail "$(tx "Checking launchctl (user + system) and plist services of VPN/Proxy/DPI bypass" "Проверяем launchctl (user + system) и plist сервисы VPN/Proxy/DPI-обхода")"
# 5. Launch plist всех клиентов
LAUNCH_LIST="happ|ngate|cryptopro|xray|v2ray|qv2ray|clash|clashx|shadow|quantumult|surge|loon|stash|sing|nekoray|kitsunebi|v2box|napster|mosdns|dnscrypt|cloudflared|adguard|nextdns|smartdns|stubby|unbound|coredns|outline|wireguard|tailscale|headscale|mullvad|proton|expressvpn|nord|surfshark|pia|privateinternetaccess|ivpn|windscribe|purevpn|vypr|cyberghost|tunnelbear|astrill|hotspotshield|hma|openvpn|viscosity|tunnelblick|shimo|vpntracker|forticlient|paloalto|globalprotect|pulse|anyconnect|cisco|checkpoint|snx|sophos|sonicwall|zerotier|netbird|privoxy|polipo|3proxy|dante|tinyproxy|squid|mitmproxy|proxifier|proxychains|proxyswitcher|socketfilterfw|littlesnitch|lulu|tripmode|murus|icefloor|goodbyedpi|zapret|antizapret|utunws|tpws|dvtws|nfqws|spoofdpi|byedpi|ciadpi|stunnel|obfs4|meek|snowflake|tor|psiphon|safing|portmaster|unblockpro"
echo -e "$(tx "\n>> Launch services (launchd) VPN/Proxy" "\n>> Службы запуска (launchd) VPN/Прокси")" >> "$OUT"
# Без sudo `launchctl list` видит только user-домен: системные демоны
# (/Library/LaunchDaemons, например io.github.flowseal.zapretmac) там не появляются.
LAUNCHD_USER="$(launchctl list 2>/dev/null | grep -iE "$LAUNCH_LIST")"
LAUNCHD_SYSTEM="$(run_sudo launchctl list 2>/dev/null | grep -iE "$LAUNCH_LIST")"
LAUNCHD_PLISTS="$(find /Library/Launch* ~/Library/Launch* -name "*.plist" -print0 2>/dev/null | xargs -0 grep -l -iE "$LAUNCH_LIST" 2>/dev/null | head -20)"
printf '%s\n' "$LAUNCHD_USER" >> "$OUT"
echo -e "$(tx "\n>> Launch services (launchd, system domain)" "\n>> Службы запуска (launchd, system-домен)")" >> "$OUT"
printf '%s\n' "$LAUNCHD_SYSTEM" >> "$OUT"
echo -e "$(tx "\n>> launch service plists" "\n>> plist служб запуска")" >> "$OUT"
printf '%s\n' "$LAUNCHD_PLISTS" >> "$OUT"
LAUNCHD_RAW="$(printf '%s\n%s\n%s\n' "$LAUNCHD_USER" "$LAUNCHD_SYSTEM" "$LAUNCHD_PLISTS")"

say_step "$(tx "6/12 DNS traffic and PF blocks" "6/12 DNS трафик и PF блоки")"
say_step_detail "$(tx "Short DNS/mDNS/LLMNR capture: tcpdump" "Короткий capture DNS/mDNS/LLMNR: tcpdump")"
say_step_detail "$(tx "Looking for PF block events from the last hour" "Ищем PF block события за 1 час")"
# 6. DNS трафик + блоки
echo -e "$(tx "\n>> DNS traffic (30 packets)" "\n>> DNS трафик (30 пакетов)")" >> "$OUT"
capture_dns_traffic 5
echo -e "$(tx "\n>> PF blocks (1h)" "\n>> PF блоки (1ч)")" >> "$OUT"
PF_BLOCKS="$(run_sudo log show --style compact --predicate 'subsystem == "com.apple.pf"' --last 1h --info 2>/dev/null | grep -i block | head -15 || true)"
if [ -n "$PF_BLOCKS" ]; then
  printf '%s\n' "$PF_BLOCKS" >> "$OUT"
  emit_fact policy pf_blocks_recent yes "log show com.apple.pf"
else
  echo "$(tx "No PF block events found in the last hour" "PF block-события за 1ч не обнаружены")" >> "$OUT"
  emit_fact policy pf_blocks_recent no "log show com.apple.pf"
fi

say_step "$(tx "7/12 App configs" "7/12 Конфиги приложений")"
info "$(tx "Looking for VPN/proxy configs by folder names in ~/Library (file contents are not read)." "Ищем конфиги VPN/прокси по именам папок в ~/Library (содержимое не читается).")"
info "$(tx "If some folders are not accessible, the script will offer to grant access (macOS may also ask on its own); without it this step will be incomplete." "Если доступа к части папок нет, скрипт предложит выдать его (macOS может спросить и сама) — без него шаг будет неполным.")"
say_step_detail "$(tx "Scanning typical VPN/Proxy app config paths" "Сканируем типовые пути конфигов VPN/Proxy приложений")"
say_step_detail "$(tx "Looking for DPI bypass tools (ZapretMac, zapret, SpoofDPI, ByeDPI)" "Ищем DPI-обходы (ZapretMac, zapret, SpoofDPI, ByeDPI)")"
# 7. Конфиги приложений (папки)
APPS_PATHS="happ|ngate|cryptopro|xray|v2ray|qv2ray|clash|clashx|shadowrocket|shadowsocks|quantumult|surge|loon|stash|adguard|nextdns|wireguard|tailscale|headscale|mullvad|proton|expressvpn|nordvpn|surfshark|pia|privateinternetaccess|ivpn|windscribe|purevpn|vypr|cyberghost|tunnelbear|astrill|openvpn|viscosity|tunnelblick|shimo|vpntracker|globalprotect|forticlient|anyconnect|cisco|zerotier|netbird|littlesnitch|lulu|tripmode|murus|goodbyedpi|zapret|antizapret|spoofdpi|byedpi|ciadpi|unblockpro"
echo -e "$(tx "\n>> App configs" "\n>> Конфиги приложений")" >> "$OUT"
APP_SCAN_ROOTS=(~/Library/Preferences ~/Library/Application\ Support ~/Library/Caches /Applications)
scan_app_config_paths "$APPS_PATHS" "${APP_SCAN_ROOTS[@]}"
request_app_scan_access "$APPS_PATHS" "${APP_SCAN_ROOTS[@]}"
printf '%s\n' "$APP_CONFIG_PATHS" >> "$OUT"
report_app_scan_access
print_app_scan_denied

# DPI-обходы (zapret и аналоги): сопоставляем launchd, процессы, пути и PF-анкеры.
DPI_INSTALL_PATHS="$(
  for p in "/Library/Application Support/ZapretMac" "$HOME/Library/Application Support/ZapretMac" \
    /opt/zapret /usr/local/bin/spoofdpi /opt/homebrew/bin/spoofdpi /usr/local/bin/ciadpi /opt/homebrew/bin/ciadpi; do
    [ -e "$p" ] && printf '%s\n' "$p"
  done
  printf '%s\n' "$APP_CONFIG_PATHS"
)"
detect_dpi_bypass "$LAUNCHD_RAW" "$PROC_NAMES" "$DPI_INSTALL_PATHS" "$PF_REDIRECTS"
echo -e "\n>> DPI_BYPASS" >> "$OUT"
echo "present=$(has_fact interceptor dpi_bypass_present yes && echo yes || echo no)" >> "$OUT"
echo "active=$(has_fact interceptor dpi_bypass_active yes && echo yes || echo no)" >> "$OUT"
awk -F'\t' '$2=="interceptor"&&$3=="dpi_bypass_tool"{print "tool: " $4}' "$FACTS_FILE" >> "$OUT"

say_step "$(tx "8/12 Local port listeners" "8/12 Локальные слушатели портов")"
say_step_detail "$(tx "Checking who holds /dev/pf" "Проверяем, кто держит /dev/pf")"
say_step_detail "$(tx "Checking TCP LISTEN and UDP sockets on DNS/Proxy ports" "Проверяем TCP LISTEN и UDP сокеты DNS/Proxy портов")"
# 8. lsof PF + порты прокси
echo -e "$(tx "\n>> /dev/pf users" "\n>> /dev/pf пользователи")" >> "$OUT"
run_sudo lsof /dev/pf 2>/dev/null | head -10 >> "$OUT"
echo -e "$(tx "\n>> Proxy/DNS TCP ports (LISTEN)" "\n>> Прокси/DNS TCP порты (LISTEN)")" >> "$OUT"
LSOF_PROXY_PORT_ARGS=()
for _port in $SYSTEM_PROXY_LOCAL_PORTS; do
  LSOF_PROXY_PORT_ARGS+=("-iTCP:$_port")
done
run_sudo lsof -nP -sTCP:LISTEN -iTCP:53 -iTCP:5353 -iTCP:1080 -iTCP:8080 -iTCP:40000-50000 ${LSOF_PROXY_PORT_ARGS[@]+"${LSOF_PROXY_PORT_ARGS[@]}"} 2>/dev/null >> "$OUT"
echo -e "$(tx "\n>> DNS UDP sockets" "\n>> DNS UDP сокеты")" >> "$OUT"
run_sudo lsof -nP -iUDP:53 -iUDP:5353 -iUDP:5355 2>/dev/null >> "$OUT"

say_step "$(tx "9/12 Network services and proxies" "9/12 Сетевые сервисы и прокси")"
say_step_detail "$(tx "Walking network services" "Обходим network services")"
say_step_detail "$(tx "Reading DNS/proxy/PAC/bypass for each service" "Снимаем DNS/proxy/PAC/bypass для каждого сервиса")"
# 9. Сетевые сервисы + прокси настройки по каждому сервису
echo -e "$(tx "\n>> Network services" "\n>> Сетевые сервисы")" >> "$OUT"
networksetup -listallnetworkservices 2>/dev/null | sed '1d' >> "$OUT"
while IFS= read -r svc; do
  [ -z "$svc" ] && continue
  echo -e "$(tx "\n--- Service: $svc ---" "\n--- Сервис: $svc ---")" >> "$OUT"
  networksetup -getinfo "$svc" >> "$OUT" 2>&1
  networksetup -getdnsservers "$svc" >> "$OUT" 2>&1
  networksetup -getwebproxy "$svc" >> "$OUT" 2>&1
  networksetup -getsecurewebproxy "$svc" >> "$OUT" 2>&1
  networksetup -getautoproxyurl "$svc" >> "$OUT" 2>&1
  networksetup -getproxybypassdomains "$svc" >> "$OUT" 2>&1
  if { networksetup -getsecurewebproxy "$svc" 2>/dev/null; networksetup -getsocksfirewallproxy "$svc" 2>/dev/null; } | grep -q '^Enabled: Yes'; then
    PROXY_SERVICES="${PROXY_SERVICES:+$PROXY_SERVICES
}$svc"
  fi
done < <(networksetup -listallnetworkservices 2>/dev/null | sed '1d')

say_step "$(tx "10/12 DNS resolver and network extension logs" "10/12 Логи DNS резолвера и сетевых расширений")"
say_step_detail "$(tx "Filtered mDNSResponder logs (query/fail/timeout)" "Фильтрованные логи mDNSResponder (query/fail/timeout)")"
say_step_detail "$(tx "Filtered NetworkExtension logs (dns/proxy/tunnel/fail)" "Фильтрованные логи NetworkExtension (dns/proxy/tunnel/fail)")"
# 10. Логи DNS-резолвера и NetworkExtension
echo -e "$(tx "\n>> mDNSResponder logs (3m)" "\n>> mDNSResponder логи (3м)")" >> "$OUT"
log show --style compact --predicate 'process == "mDNSResponder" AND (eventMessage CONTAINS[c] "query" OR eventMessage CONTAINS[c] "fail" OR eventMessage CONTAINS[c] "timeout" OR eventMessage CONTAINS[c] "nxdomain" OR eventMessage CONTAINS[c] "servfail")' --last 3m | head -500 >> "$OUT" 2>&1
echo -e "$(tx "\n>> Network extension logs (3m)" "\n>> Логи сетевых расширений (3м)")" >> "$OUT"
log show --style compact --predicate 'subsystem == "com.apple.networkextension" AND (eventMessage CONTAINS[c] "dns" OR eventMessage CONTAINS[c] "proxy" OR eventMessage CONTAINS[c] "tunnel" OR eventMessage CONTAINS[c] "drop" OR eventMessage CONTAINS[c] "deny" OR eventMessage CONTAINS[c] "fail")' --last 3m | head -500 >> "$OUT" 2>&1

say_step "$(tx "11/12 DNS availability check" "11/12 Проверка доступности DNS")"
say_step_detail "$(tx "Collecting DNS servers from scutil/networksetup/resolv.conf" "Собираем DNS servers из scutil/networksetup/resolv.conf")"
say_step_detail "$(tx "Reading default route and utun inventory (RFC198.18 marker)" "Снимаем default route и utun inventory (RFC198.18 маркер)")"
say_step_detail "$(tx "Reading the routing table: netstat -rn" "Снимаем таблицу маршрутизации: netstat -rn")"
say_step_detail "$(tx "Checking the domain via DNS servers and the system resolver (A)" "Проверяем домен через DNS servers и системный resolver (A)")"
# 11. Проверка доступности DNS
echo -e "$(tx "\n>> DNS availability ($TEST_DOMAIN)" "\n>> DNS доступность ($TEST_DOMAIN)")" >> "$OUT"
if [ "$TEST_DOMAIN_QUERY" != "$TEST_DOMAIN" ]; then
  echo "DNS query label (IDN->ASCII): $TEST_DOMAIN_QUERY" >> "$OUT"
fi
DNS_SERVERS="$(printf '%s\n' "$SCUTIL_DNS_RAW" | awk '/nameserver\[[0-9]+\]/{print $3}' | sort -u)"
if [ -z "$DNS_SERVERS" ]; then
  DNS_SERVERS="$(networksetup -listallnetworkservices 2>/dev/null | sed '1d' | while IFS= read -r svc; do
    [ -z "$svc" ] && continue
    networksetup -getdnsservers "$svc" 2>/dev/null | awk '/^[0-9]/{print $1}'
  done | sort -u)"
fi
if [ -z "$DNS_SERVERS" ] && [ -r /etc/resolv.conf ]; then
  DNS_SERVERS="$(awk '/^nameserver /{print $2}' /etc/resolv.conf | sort -u)"
fi
echo "$(tx "DNS servers found: ${DNS_SERVERS:-none}" "DNS сервера обнаружены: ${DNS_SERVERS:-нет}")" >> "$OUT"
if [ -n "$DNS_SERVERS" ]; then
  emit_fact resolver dns_servers_detected yes "scutil/networksetup/resolv.conf"
  emit_fact resolver dns_server_count "$(printf '%s\n' "$DNS_SERVERS" | awk 'NF{c++} END{print c+0}')" "scutil/networksetup/resolv.conf"
else
  emit_fact resolver dns_servers_detected no "scutil/networksetup/resolv.conf"
fi

DEFAULT_UTUNS_ANY="$(netstat -rn 2>/dev/null | awk '$1=="default" {print $NF}' | grep '^utun' | sort -u || true)"
DEFAULT_UTUNS_V4="$(netstat -rn -f inet 2>/dev/null | awk '$1=="default" {print $NF}' | grep '^utun' | sort -u || true)"
DEFAULT_ROUTE_IF="$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')"
emit_fact route default_interface "${DEFAULT_ROUTE_IF:-unknown}" "route -n get default"
if [ -n "$DEFAULT_UTUNS_V4" ] || { [ -n "${DEFAULT_ROUTE_IF:-}" ] && printf '%s' "$DEFAULT_ROUTE_IF" | grep -q '^utun'; }; then
  emit_fact route default_via_utun yes "netstat/route"
else
  emit_fact route default_via_utun no "netstat/route"
fi
echo -e "$(tx "\n>> Routing (netstat -rn)" "\n>> Маршрутизация (netstat -rn)")" >> "$OUT"
netstat -rn >> "$OUT" 2>&1
echo -e "\n>> DEFAULT_ROUTE_SUMMARY" >> "$OUT"
echo "default_route_interface=${DEFAULT_ROUTE_IF:-unknown}" >> "$OUT"
if [ -n "$DEFAULT_UTUNS_V4" ]; then
  echo "default_utun_ipv4=$(printf '%s' "$DEFAULT_UTUNS_V4" | tr '\n' ' ' | sed 's/[[:space:]]*$//')" >> "$OUT"
else
  echo "default_utun_ipv4=none" >> "$OUT"
fi
if [ -n "$DEFAULT_UTUNS_ANY" ]; then
  echo "default_utun_any=$(printf '%s' "$DEFAULT_UTUNS_ANY" | tr '\n' ' ' | sed 's/[[:space:]]*$//')" >> "$OUT"
else
  echo "default_utun_any=none" >> "$OUT"
fi
if [ -n "$DEFAULT_UTUNS_ANY" ] && [ -z "$DEFAULT_UTUNS_V4" ]; then
  echo "$(tx "note=utun in default seen only in the general/IPv6-heavy netstat view; this can be normal for macOS" "note=utun в default замечены только в общем/часто IPv6 представлении netstat; это может быть штатно для macOS")" >> "$OUT"
fi

echo -e "$(tx "\n>> INTERFACE_IP_ADDRESSES (active IPv4/IPv6)" "\n>> INTERFACE_IP_ADDRESSES (активные IPv4/IPv6)")" >> "$OUT"
IFACE_IP_INVENTORY="$(ifconfig 2>/dev/null | parse_ifconfig_ips)"
if [ -n "$IFACE_IP_INVENTORY" ]; then
  while IFS=$'\t' read -r ui v4 v6g v6l; do
    [ -z "${ui:-}" ] && continue
    echo "$ui ipv4=$v4 ipv6=$v6g ipv6_linklocal=$v6l" >> "$OUT"
    emit_fact ip iface_addr "iface=$ui;ipv4=$v4;ipv6=$v6g;ipv6_ll=$v6l" "ifconfig"
    if [ -n "${DEFAULT_ROUTE_IF:-}" ] && [ "$ui" = "$DEFAULT_ROUTE_IF" ]; then
      emit_fact ip default_iface_ipv4 "$v4" "ifconfig"
      emit_fact ip default_iface_ipv6 "$v6g" "ifconfig"
      if ip_is_apipa "${v4%%,*}"; then
        emit_fact ip default_iface_apipa yes "ifconfig"
        add_cause "$(tx "Default interface $ui has a link-local address ($v4): DHCP did not assign an IP" "На основном интерфейсе $ui link-local адрес ($v4): DHCP не выдал IP-адрес")"
      fi
    fi
  done <<< "$IFACE_IP_INVENTORY"
else
  echo "none" >> "$OUT"
fi

echo -e "$(tx "\n>> UTUN interfaces (inventory)" "\n>> UTUN интерфейсы (inventory)")" >> "$OUT"
UTUN_INVENTORY="$(
  ifconfig 2>/dev/null | awk '
    function flush_iface() {
      if (iface == "") return
      out_ip=(ip=="" ? "none" : ip)
      rfc=((out_ip ~ /^198\.18\./ || out_ip ~ /^198\.19\./) ? "yes" : "no")
      print iface "\t" state "\t" out_ip "\t" rfc
    }
    /^[[:alnum:]_.-]+:/ {
      flush_iface()
      iface=$1
      sub(/:.*/, "", iface)
      if (iface ~ /^utun[0-9]+$/) {
        state=(($0 ~ /UP/ && $0 ~ /RUNNING/) ? "UP+RUNNING" : "OTHER")
        ip=""
      } else {
        iface=""
        state=""
        ip=""
      }
      next
    }
    iface != "" && /^[[:space:]]*inet / {
      line=$0
      sub(/^[[:space:]]*inet /, "", line)
      sub(/[[:space:]].*$/, "", line)
      ip=line
    }
    END {
      flush_iface()
    }'
)"
if [ -n "$UTUN_INVENTORY" ]; then
  emit_fact route utun_present yes "ifconfig"
  while IFS=$'\t' read -r ui st ip rfc; do
    [ -z "${ui:-}" ] && continue
    echo "$ui state=$st inet=$ip rfc19818=$rfc" >> "$OUT"
    emit_fact route utun_iface "iface=$ui;state=$st;ip=$ip;rfc19818=$rfc" "ifconfig"
    if [ "$rfc" = "yes" ]; then
      emit_fact route utun_rfc19818_present yes "ifconfig"
      if [ -n "${DEFAULT_ROUTE_IF:-}" ] && [ "$ui" = "$DEFAULT_ROUTE_IF" ]; then
        add_cause "$(tx "Default route via $ui with tunnel address $ip (198.18/15)" "Default route через $ui с tunnel-адресом $ip (198.18/15)")"
      fi
    fi
  done <<< "$UTUN_INVENTORY"
else
  emit_fact route utun_present no "ifconfig"
fi

# 11a. Wi-Fi ручной DNS/прокси
if command -v rg >/dev/null 2>&1; then
  WIFI_SVC="$(networksetup -listallnetworkservices 2>/dev/null | sed '1d' | rg -m 1 -i 'wi-?fi')"
else
  WIFI_SVC="$(networksetup -listallnetworkservices 2>/dev/null | sed '1d' | grep -im 1 'wi-\\?fi')"
fi
if [ -n "${WIFI_SVC:-}" ]; then
  echo -e "$(tx "\n>> Wi-Fi manual DNS/proxy" "\n>> Wi-Fi ручной DNS/прокси")" >> "$OUT"
  WIFI_DNS="$(networksetup -getdnsservers "$WIFI_SVC" 2>/dev/null)"
  if printf '%s' "$WIFI_DNS" | grep -q "There aren't any DNS Servers set"; then
    echo "$(tx "Wi-Fi DNS: not set manually (DHCP/Auto)" "Wi-Fi DNS: не задан вручную (DHCP/Авто)")" >> "$OUT"
  else
    echo "$(tx "Wi-Fi DNS: set manually -> $WIFI_DNS" "Wi-Fi DNS: вручную задан -> $WIFI_DNS")" >> "$OUT"
  fi
  WIFI_PROXY="$(networksetup -getwebproxy "$WIFI_SVC" 2>/dev/null | awk -F': ' '/Enabled:/{print $2; exit}')"
  WIFI_SPROXY="$(networksetup -getsecurewebproxy "$WIFI_SVC" 2>/dev/null | awk -F': ' '/Enabled:/{print $2; exit}')"
  WIFI_PAC="$(networksetup -getautoproxyurl "$WIFI_SVC" 2>/dev/null | awk -F': ' '/Enabled:/{print $2; exit}')"
  echo "$(tx "Wi-Fi HTTP proxy: ${WIFI_PROXY:-unknown}" "Wi-Fi HTTP прокси: ${WIFI_PROXY:-неизвестно}")" >> "$OUT"
  echo "$(tx "Wi-Fi HTTPS proxy: ${WIFI_SPROXY:-unknown}" "Wi-Fi HTTPS прокси: ${WIFI_SPROXY:-неизвестно}")" >> "$OUT"
  echo "$(tx "Wi-Fi PAC: ${WIFI_PAC:-unknown}" "Wi-Fi PAC: ${WIFI_PAC:-неизвестно}")" >> "$OUT"
  if [ "${WIFI_PROXY:-No}" = "Yes" ] || [ "${WIFI_SPROXY:-No}" = "Yes" ] || [ "${WIFI_PAC:-No}" = "Yes" ]; then
    emit_fact interceptor wifi_proxy_enabled yes "networksetup $WIFI_SVC"
  else
    emit_fact interceptor wifi_proxy_enabled no "networksetup $WIFI_SVC"
  fi
fi
if command -v dig >/dev/null 2>&1; then
  emit_fact resolver probe_tool_available yes "dig"
  DNS_TOTAL=0
  DNS_FAIL=0
  DNS_OK=0
  for s in $DNS_SERVERS; do
    DNS_TOTAL=$((DNS_TOTAL + 1))
    PROBE_RESULT="$(dig_probe "$TEST_DOMAIN_QUERY" A "$s")"
    PROBE_STATE="$(printf '%s' "$PROBE_RESULT" | cut -d'|' -f1)"
    PROBE_REASON="$(printf '%s' "$PROBE_RESULT" | cut -d'|' -f2)"
    PROBE_ANS="$(printf '%s' "$PROBE_RESULT" | cut -d'|' -f3)"
    PROBE_IPS="$(printf '%s' "$PROBE_RESULT" | cut -d'|' -f4)"
    if [ "$PROBE_STATE" = "ok" ]; then
      echo "$(tx "OK $s [A] status=$PROBE_REASON answers=$PROBE_ANS ips=$PROBE_IPS" "УСПЕХ $s [A] status=$PROBE_REASON answers=$PROBE_ANS ips=$PROBE_IPS")" >> "$OUT"
      DNS_OK=$((DNS_OK + 1))
    else
      echo "$(tx "FAIL $s [A] reason=$PROBE_REASON answers=$PROBE_ANS" "СБОЙ $s [A] reason=$PROBE_REASON answers=$PROBE_ANS")" >> "$OUT"
      DNS_SERVER_FAILS+=("$s|$PROBE_REASON")
      DNS_FAIL=$((DNS_FAIL + 1))
    fi
    emit_fact resolver dns_server_probe "server=$s;rr=A;result=$PROBE_STATE;reason=$PROBE_REASON;answers=$PROBE_ANS;ips=$PROBE_IPS" "dig"
  done
  emit_fact resolver dns_server_probe_total "$DNS_TOTAL" "dig"
  emit_fact resolver dns_server_probe_ok "$DNS_OK" "dig"
  emit_fact resolver dns_server_probe_fail "$DNS_FAIL" "dig"
  if [ "$DNS_OK" -gt 0 ]; then
    emit_fact resolver dns_servers_any_ok yes "dig"
  else
    emit_fact resolver dns_servers_any_ok no "dig"
  fi
  if [ "$DNS_TOTAL" -gt 0 ] && [ "$DNS_FAIL" -eq "$DNS_TOTAL" ]; then
    emit_fact resolver dns_servers_all_fail yes "dig"
  else
    emit_fact resolver dns_servers_all_fail no "dig"
  fi
  SYS_OK=0
  PROBE_RESULT="$(dig_probe "$TEST_DOMAIN_QUERY" A)"
  PROBE_STATE="$(printf '%s' "$PROBE_RESULT" | cut -d'|' -f1)"
  PROBE_REASON="$(printf '%s' "$PROBE_RESULT" | cut -d'|' -f2)"
  PROBE_ANS="$(printf '%s' "$PROBE_RESULT" | cut -d'|' -f3)"
  PROBE_IPS="$(printf '%s' "$PROBE_RESULT" | cut -d'|' -f4)"
  if [ "$PROBE_STATE" = "ok" ]; then
    echo "$(tx "OK system resolver [A] status=$PROBE_REASON answers=$PROBE_ANS ips=$PROBE_IPS" "УСПЕХ системный резолвер [A] status=$PROBE_REASON answers=$PROBE_ANS ips=$PROBE_IPS")" >> "$OUT"
    SYS_OK=$((SYS_OK + 1))
  else
    echo "$(tx "FAIL system resolver [A] reason=$PROBE_REASON answers=$PROBE_ANS" "СБОЙ системный резолвер [A] reason=$PROBE_REASON answers=$PROBE_ANS")" >> "$OUT"
  fi
  emit_fact resolver system_probe "rr=A;result=$PROBE_STATE;reason=$PROBE_REASON;answers=$PROBE_ANS;ips=$PROBE_IPS" "dig system"
  if [ "$SYS_OK" -gt 0 ]; then
    emit_fact resolver system_resolver_ok yes "dig system"
  else
    add_cause "$(tx "The system resolver does not resolve $TEST_DOMAIN (A)" "Системный резолвер не резолвит $TEST_DOMAIN (A)")"
    emit_fact resolver system_resolver_ok no "dig system"
  fi
elif command -v nslookup >/dev/null 2>&1; then
  emit_fact resolver probe_tool_available yes "nslookup"
  DNS_TOTAL=0
  DNS_FAIL=0
  DNS_OK=0
  for s in $DNS_SERVERS; do
    DNS_TOTAL=$((DNS_TOTAL + 1))
    NS_OUT="$(nslookup -timeout=2 "$TEST_DOMAIN_QUERY" "$s" 2>&1 || true)"
    if printf '%s\n' "$NS_OUT" | grep -Eiq 'NXDOMAIN|SERVFAIL|REFUSED|timed out|no servers could be reached'; then
      echo "$(tx "FAIL $s [A] reason=$(printf '%s\n' "$NS_OUT" | head -1)" "СБОЙ $s [A] reason=$(printf '%s\n' "$NS_OUT" | head -1)")" >> "$OUT"
      DNS_SERVER_FAILS+=("$s|$(nslookup_probe "$TEST_DOMAIN_QUERY" "$s" | cut -d'|' -f2)")
      DNS_FAIL=$((DNS_FAIL + 1))
      emit_fact resolver dns_server_probe "server=$s;rr=MIXED;result=fail;reason=NSLOOKUP_ERROR;answers=0" "nslookup"
    else
      echo "$(tx "OK $s [A]" "УСПЕХ $s [A]")" >> "$OUT"
      DNS_OK=$((DNS_OK + 1))
      emit_fact resolver dns_server_probe "server=$s;rr=MIXED;result=ok;reason=NOERROR;answers=1" "nslookup"
    fi
  done
  emit_fact resolver dns_server_probe_total "$DNS_TOTAL" "nslookup"
  emit_fact resolver dns_server_probe_ok "$DNS_OK" "nslookup"
  emit_fact resolver dns_server_probe_fail "$DNS_FAIL" "nslookup"
  if [ "$DNS_OK" -gt 0 ]; then
    emit_fact resolver dns_servers_any_ok yes "nslookup"
  else
    emit_fact resolver dns_servers_any_ok no "nslookup"
  fi
  if [ "$DNS_TOTAL" -gt 0 ] && [ "$DNS_FAIL" -eq "$DNS_TOTAL" ]; then
    emit_fact resolver dns_servers_all_fail yes "nslookup"
  else
    emit_fact resolver dns_servers_all_fail no "nslookup"
  fi
  NS_SYS_OUT="$(nslookup -timeout=2 "$TEST_DOMAIN_QUERY" 2>&1 || true)"
  if printf '%s\n' "$NS_SYS_OUT" | grep -Eiq 'NXDOMAIN|SERVFAIL|REFUSED|timed out|no servers could be reached'; then
    echo "$(tx "FAIL system resolver [A]" "СБОЙ системный резолвер [A]")" >> "$OUT"
    add_cause "$(tx "The system resolver does not resolve $TEST_DOMAIN (nslookup)" "Системный резолвер не резолвит $TEST_DOMAIN (nslookup)")"
    emit_fact resolver system_resolver_ok no "nslookup system"
  else
    echo "$(tx "OK system resolver [A]" "УСПЕХ системный резолвер [A]")" >> "$OUT"
    emit_fact resolver system_resolver_ok yes "nslookup system"
  fi
else
  echo "$(tx "dig/nslookup not found, skipping the DNS check" "dig/nslookup не найден, пропуск проверки DNS")" >> "$OUT"
  emit_fact resolver probe_tool_available no "dig/nslookup"
fi

say_step "$(tx "12/12 Heuristics, scoped probe and final classification" "12/12 Эвристика, scoped probe и итоговая классификация")"
say_step_detail "$(tx "Applying cause heuristics (proxy/pf/hosts/resolver/utun)" "Применяем эвристики causes (proxy/pf/hosts/resolver/utun)")"
say_step_detail "$(tx "SCUTIL_SCOPED_NS_PROBE: checking the domain via scoped nameservers" "SCUTIL_SCOPED_NS_PROBE: проверка домена по scoped nameserver")"
say_step_detail "E2E curl probe: resolve/connect/tls/http"
say_step_detail "$(tx "Tunnel overlay: system proxy vs VPN routes, utun owners, browser path via the proxy" "Наложение туннелей: системный прокси vs VPN-маршруты, владельцы utun, путь браузера через прокси")"
say_step_detail "$(tx "Building DNS_ONLY_RESULT, E2E_RESULT, PRIMARY_CLASSIFICATION and EVIDENCE_MATRIX" "Формируем DNS_ONLY_RESULT, E2E_RESULT, PRIMARY_CLASSIFICATION и EVIDENCE_MATRIX")"
# 12. Эвристика: возможные причины проблем с DNS
if ! printf '%s\n' "$SCUTIL_DNS_RAW" | grep -q "nameserver\\["; then
  add_cause "$(tx "No DNS servers found in scutil --dns" "DNS серверы не обнаружены в scutil --dns")"
  emit_fact resolver nameserver_missing yes "scutil --dns"
else
  emit_fact resolver nameserver_missing no "scutil --dns"
fi

# Сама причина/заметка про прокси формируется в run_tunnel_overlay_check: она
# зависит от того, проходит ли через прокси запрос к домену (путь браузера).
if printf '%s\n' "$SCUTIL_PROXY_RAW" | grep -Eq "HTTPEnable : 1|HTTPSEnable : 1|SOCKSEnable : 1|ProxyAutoConfigEnable : 1"; then
  emit_fact interceptor system_proxy_enabled yes "scutil --proxy"
else
  emit_fact interceptor system_proxy_enabled no "scutil --proxy"
fi

if run_sudo pfctl -s info 2>/dev/null | grep -q "Status: Enabled"; then
  if run_sudo pfctl -s rules 2>/dev/null | grep -Eiq '(^|[[:space:]])(block|drop)[[:space:]]'; then
    add_cause "$(tx "PF is enabled and has block/drop rules: DNS filtering is possible" "PF включен и есть block/drop правила: возможна фильтрация DNS")"
    emit_fact policy pf_block_rules yes "pfctl -s rules"
  else
    emit_fact policy pf_block_rules no "pfctl -s rules"
  fi
fi

DNS_LISTEN="$({
  run_sudo lsof -nP -sTCP:LISTEN -iTCP:53 2>/dev/null | awk 'NR>1 {print $1}'
  run_sudo lsof -nP -iUDP:53 2>/dev/null | awk 'NR>1 {print $1}'
} | sort -u | grep -v mDNSResponder || true)"
if [ -n "$DNS_LISTEN" ]; then
  emit_fact interceptor local_dns_listener_present yes "lsof :53"
  # Слушатель :53 перехватывает DNS, только если система на него указывает
  # (nameserver 127.x/::1) или PF заворачивает на него трафик. Иначе это,
  # например, проброс порта limactl/docker, к системному DNS отношения не имеющий.
  if printf '%s\n' "$SCUTIL_DNS_RAW" | awk '/nameserver\[[0-9]+\]/{print $3}' | grep -Eq '^(127\.|::1$|0\.0\.0\.0$)' \
    || has_fact policy pf_traffic_redirect yes; then
    emit_fact interceptor local_dns_listener_in_use yes "lsof :53 + scutil nameserver"
    add_cause "$(tx "Local processes listen on port 53 and the system DNS points to them: $DNS_LISTEN" "Локальные процессы слушают 53 порт, и системный DNS указывает на них: $DNS_LISTEN")"
  else
    emit_fact interceptor local_dns_listener_in_use no "lsof :53 + scutil nameserver"
    add_note "$(tx "Port 53 is held by $(printf '%s' "$DNS_LISTEN" | tr '\n' ' ')but the system DNS does not point to it: this does not affect name resolution (typically port forwarding of lima/docker)" "Порт 53 занят: $(printf '%s' "$DNS_LISTEN" | tr '\n' ' ')— но системный DNS на него не указывает, на резолвинг это не влияет (обычно проброс порта lima/docker)")"
  fi
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    emit_fact interceptor local_dns_listener_process "$p" "lsof :53"
  done <<< "$DNS_LISTEN"
else
  emit_fact interceptor local_dns_listener_present no "lsof :53"
fi

if [ -d /etc/resolver ] && [ -n "$(find /etc/resolver -maxdepth 1 -type f 2>/dev/null | head -1)" ]; then
  add_cause "$(tx "Custom resolver files exist in /etc/resolver" "Есть кастомные resolver-файлы в /etc/resolver")"
  echo -e "$(tx "\n>> /etc/resolver (files)" "\n>> /etc/resolver (файлы)")" >> "$OUT"
  ls -la /etc/resolver >> "$OUT" 2>&1
  emit_fact resolver custom_resolver_files yes "/etc/resolver"

  TEST_RESOLVER_SCOPE=no
  while IFS= read -r resolver_file; do
    resolver_name="$(basename "$resolver_file")"
    case "$TEST_DOMAIN" in
      "$resolver_name"|*."$resolver_name")
        TEST_RESOLVER_SCOPE=yes
        break
        ;;
    esac
  done < <(find /etc/resolver -maxdepth 1 -type f 2>/dev/null)
  emit_fact resolver test_domain_resolver_scope "$TEST_RESOLVER_SCOPE" "/etc/resolver scope"
  if [ "$TEST_RESOLVER_SCOPE" = "yes" ]; then
    add_cause "$(tx "A custom /etc/resolver scope applies to $TEST_DOMAIN" "Для $TEST_DOMAIN действует кастомный /etc/resolver scope")"
  fi
else
  emit_fact resolver custom_resolver_files no "/etc/resolver"
  emit_fact resolver test_domain_resolver_scope no "/etc/resolver scope"
fi

if grep -vE '^\s*#|^\s*$' /etc/hosts | grep -vE 'localhost|broadcasthost|ip6-' >/dev/null; then
  add_cause "$(tx "Custom entries exist in /etc/hosts" "Есть кастомные записи в /etc/hosts")"
  emit_fact resolver custom_hosts_entries yes "/etc/hosts"

  TEST_DOMAIN_ERE="$(escape_ere "$TEST_DOMAIN")"
  if grep -vE '^\s*#|^\s*$' /etc/hosts | grep -Eiq "(^|[[:space:]])$TEST_DOMAIN_ERE([[:space:]]|$)"; then
    emit_fact resolver test_domain_hosts_override yes "/etc/hosts"
    add_cause "$(tx "Domain $TEST_DOMAIN found in /etc/hosts" "Домен $TEST_DOMAIN найден в /etc/hosts")"
  else
    emit_fact resolver test_domain_hosts_override no "/etc/hosts"
  fi
else
  emit_fact resolver custom_hosts_entries no "/etc/hosts"
  emit_fact resolver test_domain_hosts_override no "/etc/hosts"
fi

if systemextensionsctl list 2>/dev/null | grep -Eiq 'activated[[:space:]]+enabled.*(tailscale|wireguard|cloudflare|nextdns|adguard|proton|mullvad|nord|surfshark|expressvpn|cisco|forti|globalprotect|littlesnitch|lulu|tripmode|clash|happ|ngate|v2ray|xray)'; then
  add_cause "$(tx "VPN/filtering network extensions are active: DNS filtering is possible" "Активны сетевые расширения VPN/фильтрации: возможна фильтрация DNS")"
  emit_fact interceptor active_network_extension yes "systemextensionsctl list"
else
  emit_fact interceptor active_network_extension no "systemextensionsctl list"
fi

ACTIVE_UTUNS="$(ifconfig 2>/dev/null | awk 'BEGIN{RS="";} $1 ~ /^utun[0-9]+:$/ {if ($0 ~ /UP/ && $0 ~ /RUNNING/ && $0 ~ /inet /) {sub(":","",$1); print $1}}' | sort -u)"
if [ -n "$ACTIVE_UTUNS" ]; then
  add_cause "$(tx "Active utun interfaces (UP+RUNNING+inet): $ACTIVE_UTUNS" "Активные utun-интерфейсы (UP+RUNNING+inet): $ACTIVE_UTUNS")"
  emit_fact route active_utun yes "ifconfig utun*"
else
  emit_fact route active_utun no "ifconfig utun*"
fi
if [ -n "$DEFAULT_UTUNS_V4" ]; then
  DEFAULT_UTUNS_INLINE="$(printf '%s' "$DEFAULT_UTUNS_V4" | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
  add_cause "$(tx "Default route via utun (IPv4 netstat -f inet): $DEFAULT_UTUNS_INLINE" "Маршрут по умолчанию через utun (IPv4 netstat -f inet): $DEFAULT_UTUNS_INLINE")"
fi
if [ -n "${DEFAULT_ROUTE_IF:-}" ] && printf '%s' "$DEFAULT_ROUTE_IF" | grep -q '^utun'; then
  add_cause "$(tx "Default route via utun (route get): $DEFAULT_ROUTE_IF" "Маршрут по умолчанию через utun (route get): $DEFAULT_ROUTE_IF")"
fi

run_scoped_resolver_probes "$SCUTIL_DNS_RAW" "$TEST_DOMAIN_QUERY"
classify_dns_server_failures
run_external_dns_probes "$TEST_DOMAIN_QUERY"
classify_external_probe_for_internal_domain
run_cross_resolver_consistency_check
run_e2e_curl_probe "$TEST_DOMAIN" "$TEST_DOMAIN_QUERY"
run_tunnel_overlay_check "$TEST_DOMAIN" "$TEST_DOMAIN_QUERY"
run_external_ip_probes
render_dual_mode_sections
render_evidence_sections

echo -e "$(tx "\n>> Possible causes of DNS problems" "\n>> Возможные причины проблем с DNS")" >> "$OUT"
if [ "${#CAUSES[@]}" -eq 0 ]; then
  echo "$(tx "No obvious causes found by the heuristics" "Не найдено явных причин по эвристикам")" >> "$OUT"
else
  for c in "${CAUSES[@]}"; do
    echo "- $c" >> "$OUT"
  done
fi
if [ "${#COVERAGE_GAPS[@]}" -gt 0 ]; then
  echo -e "$(tx "\n>> REPORT INCOMPLETE: check limitations" "\n>> ОТЧЁТ НЕПОЛНЫЙ: ограничения проверки")" >> "$OUT"
  for c in "${COVERAGE_GAPS[@]}"; do
    echo "- $c" >> "$OUT"
  done
fi
if [ "${#NOTES[@]}" -gt 0 ]; then
  echo -e "$(tx "\n>> For your information (not problems)" "\n>> К сведению (не проблемы)")" >> "$OUT"
  for c in "${NOTES[@]}"; do
    echo "- $c" >> "$OUT"
  done
fi

flush_step_details

title "$(tx "Check result" "Результат проверки")"
if [ "$E2E_VERDICT" = "PASS" ] && { [ "$PROXY_E2E_VERDICT" = "FAIL" ] || [ "$PROXY_E2E_VERDICT" = "DEGRADED" ]; }; then
  printf '  %s%s! %s%s\n' "$BOLD" "$YELLOW" "$(proxy_partial_status)" "$RESET"
elif [ "$DNS_ONLY_VERDICT" = "PASS" ] && [ "$E2E_VERDICT" = "PASS" ]; then
  printf '  %s%s✓ %s%s\n' "$BOLD" "$GREEN" "$(tx "TEST PASSED: the host is reachable, TLS and HTTP are fine" "ТЕСТ УСПЕШНО ПРОЙДЕН: хост доступен, TLS и HTTP в норме")" "$RESET"
elif [ "$DNS_ONLY_VERDICT" = "PASS" ] && [ "$PRIMARY_CLASSIFICATION" = "tls_certificate_or_trust_issue" ]; then
  printf '  %s%s! %s%s\n' "$BOLD" "$YELLOW" "$(tx "TEST PARTIALLY PASSED: the host is reachable, but the TLS certificate failed the trust check" "ТЕСТ ЧАСТИЧНО ПРОЙДЕН: хост доступен, но TLS сертификат не прошел проверку доверия")" "$RESET"
else
  printf '  %s%s✗ %s%s\n' "$BOLD" "$RED" "$(tx "TEST FAILED: there are problems with reachability, resolving or TLS" "ТЕСТ НЕ ПРОЙДЕН: есть проблемы с доступностью, резолвингом или TLS")" "$RESET"
fi
if [ "$PROXY_E2E_VERDICT" != "not_run" ]; then
  if [ "$E2E_VERDICT" = "PASS" ]; then
    ok "$(tx "Directly (ping, host, curl, apps without a proxy): the host opens" "Напрямую (ping, host, curl, приложения без прокси): хост открывается")"
  else
    fail "$(tx "Directly (ping, host, curl, apps without a proxy): the host does not open" "Напрямую (ping, host, curl, приложения без прокси): хост не открывается")"
  fi
  if [ "$PROXY_E2E_VERDICT" = "PASS" ]; then
    ok "$(tx "Through the system proxy $PROXY_ENDPOINT (browsers): the host opens" "Через системный прокси $PROXY_ENDPOINT (браузеры): хост открывается")"
  else
    fail "$(tx "Through the system proxy $PROXY_ENDPOINT (browsers): the host does not open" "Через системный прокси $PROXY_ENDPOINT (браузеры): хост не открывается")"
  fi
fi
print_tunnel_roles
print_device_ips
if [ "${#CAUSES[@]}" -eq 0 ]; then
  ok "$(tx "No obvious DNS problems found by the heuristics." "Не найдено явных проблем с DNS по эвристике.")"
else
  title "$(tx "Possible problems" "Возможные проблемы")"
  for c in "${CAUSES[@]}"; do
    warn "$c"
  done
fi
if [ "${#NOTES[@]}" -gt 0 ]; then
  title "$(tx "For your information (not problems)" "К сведению (не проблемы)")"
  for c in "${NOTES[@]}"; do
    info "$c"
  done
fi
if [ "${#COVERAGE_GAPS[@]}" -gt 0 ]; then
  title "$(tx "Report incomplete: some checks were not performed" "Отчёт неполный: часть проверок не выполнена")"
  for c in "${COVERAGE_GAPS[@]}"; do
    warn "$c"
  done
fi
title "$(tx "Report" "Отчёт")"
info "$(tx "Saved to: ${MAGENTA}${OUT}${RESET}" "Сохранён в: ${MAGENTA}${OUT}${RESET}")"
reveal_report_in_finder "$OUT"
# «Полный доступ к диску» — широкое разрешение: предлагаем вернуть его обратно,
# но только если этот запуск сам его запрашивал.
if [ "$FDA_GRANTED_NOW" -eq 1 ]; then
  title "$(tx "Disk access" "Доступ к диску")"
  info "$(tx "Full Disk Access for $(terminal_app_name) was needed only while the script ran." "«Полный доступ к диску» для $(terminal_app_name) был нужен только на время работы скрипта.")"
  info "$(tx "You can turn it off: System Settings > Privacy & Security > Full Disk Access > switch off $(terminal_app_name)." "Его можно отключить: Системные настройки → Конфиденциальность и безопасность → Полный доступ к диску → выключите переключатель рядом с $(terminal_app_name).")"
fi
printf '\n'
