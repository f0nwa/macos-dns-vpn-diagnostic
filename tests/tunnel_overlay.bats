#!/usr/bin/env bats
# Наложение туннелей: системный прокси одного клиента (Happ/xray на 127.0.0.1)
# и VPN другого (NGate: utun4 + split-DNS). Сценарий взят из реального отчёта:
# ping/host резолвят и открывают внутренний хост, а браузер через прокси — нет.
# Системные команды (lsof/route/netstat/curl/ps) подменяются функциями-заглушками.

load 'lib/extract'

FIXTURES="$BATS_TEST_DIRNAME/fixtures"

setup() {
  source_fns emit_fact has_fact fact_value ip_is_private \
    system_resolver_ips parse_scutil_proxy select_https_proxy proxy_host_is_local report_service_proxies \
    proxy_exception_matches parse_utun_owners vpn_app_hint describe_pid route_iface_for \
    detect_route_overlaps utun_owner_of run_proxy_e2e_probe run_tunnel_overlay_check \
    parse_scutil_resolvers effective_resolver_for attribute_resolver_iface client_fix_hint \
    nameservers_answer_ok tunnel_label run_tunnel_arbitration \
    join_by_semicolon add_hypothesis confidence_label system_resolver_ips_all_private build_hypotheses
  FACTS_FILE="$(mktemp)"
  OUT="$(mktemp)"
  TS_TAG="test"
  CAUSES=()
  NOTES=()
  PROC_NAMES="$(printf '%s\n' Happ happd xray ngateclient ngateclienttuns)"
  SCUTIL_PROXY_RAW="$(cat "$FIXTURES/scutil_proxy_happ.txt")"
  PROXY_SERVICES="Ethernet"
  E2E_VERDICT="PASS"
  CURL_EC=56
  CURL_META="000|0.001|0|502"
  LSOF_ALL="ngateclie 5315 root 9u systm 0x1 0t0 [ctl com.apple.net.utun_control id 9 unit 5]"
  ROUTE_TARGET_IFACE="utun4"
  NETSTAT_OUT=$'default            192.168.64.1       UGScg                 en0\n10.3.32/24         10.248.0.1         UGSc                utun4'
  printf '%s\n' \
    $'1\troute\tutun_iface\tiface=utun4;state=UP+RUNNING;ip=10.248.0.221;rfc19818=no\ttest' \
    $'1\troute\tutun_iface\tiface=utun0;state=UP+RUNNING;ip=none;rfc19818=no\ttest' \
    $'1\tresolver\tdns_server_probe\tserver=10.200.60.241;rr=A;result=ok;reason=NOERROR;answers=1;ips=10.200.60.201\ttest' \
    $'1\tresolver\tsystem_probe\trr=A;result=ok;reason=NOERROR;answers=1;ips=10.200.60.201\ttest' \
    $'1\te2e\tremote_ip\t10.200.60.201\ttest' \
    $'1\te2e\tverdict\tPASS\ttest' > "$FACTS_FILE"
}

teardown() {
  rm -f "$FACTS_FILE" "$OUT"
}

# add_cause/add_note в скрипте однострочные — extract_fn их не берёт.
add_cause() { CAUSES+=("$1"); }
add_note() { NOTES+=("$1"); }

@test "отчёт по сервису: выключенные HTTP и HTTPS не дублируют сохранённый localhost" {
  networksetup() {
    printf 'Enabled: No\nServer: 127.0.0.1\nPort: 10809\nAuthenticated Proxy Enabled: 0\n'
  }
  report_service_proxies "Wi-Fi" > "$OUT"
  [ "$(cat "$OUT")" = "http_proxy=off https_proxy=off" ]
  [ "$PROXY_SERVICES" = "Ethernet" ]
}

@test "отчёт по сервису: адрес включённого HTTPS остаётся виден ровно один раз" {
  networksetup() {
    if [ "$1" = "-getsecurewebproxy" ]; then echo "Enabled: Yes"; else echo "Enabled: No"; fi
    printf 'Server: 127.0.0.1\nPort: 10809\nAuthenticated Proxy Enabled: 0\n'
  }
  report_service_proxies "Wi-Fi" > "$OUT"
  [ "$(grep -Fc 'Server: 127.0.0.1' "$OUT")" -eq 1 ]
  grep -q '^Port: 10809$' "$OUT"
  grep -q '^Enabled: Yes$' "$OUT"
  [ "$PROXY_SERVICES" = $'Ethernet\nWi-Fi' ]
}

@test "отчёт по сервису: ошибка networksetup видна, включённый SOCKS учитывается" {
  networksetup() {
    case "$1" in
      -getwebproxy) echo 'Ошибка чтения HTTP' >&2; return 1 ;;
      -getsecurewebproxy) echo 'Enabled: No' ;;
      -getsocksfirewallproxy) echo 'Enabled: Yes' ;;
    esac
  }
  report_service_proxies "Wi-Fi" > "$OUT"
  grep -q 'Ошибка чтения HTTP' "$OUT"
  [ "$PROXY_SERVICES" = $'Ethernet\nWi-Fi' ]
}

# --- заглушки системных команд ---
run_with_timeout() { shift; "$@"; }
run_sudo() { "$@"; }
lsof() {
  case "$*" in
    *-sTCP:LISTEN*) printf 'COMMAND PID USER\nxray 2926 root 7u IPv4 0x1 0t0 TCP 127.0.0.1:10809 (LISTEN)\n' ;;
    *) printf '%s\n' "$LSOF_ALL" ;;
  esac
}
route() {
  case "$*" in
    *10.200.60.241*|*10.200.60.242*) echo "  interface: ${ROUTE_DNS_IFACE:-utun4}" ;;
    *8.8.8.8*|*2001:4860*|*80.58.61.*) echo "  interface: en0" ;;
    *) echo "  interface: $ROUTE_TARGET_IFACE" ;;
  esac
}
netstat() { printf '%s\n' "$NETSTAT_OUT"; }
ps() {
  case "$*" in
    *"comm= -p 2926"*) echo "/Applications/Happ.app/Contents/MacOS/xray" ;;
    *"ppid= -p 2926"*) echo "62901" ;;
    *"comm= -p 62901"*) echo "/Library/PrivilegedHelperTools/happd" ;;
    *"comm= -p 5315"*) echo "/opt/ngate/ngateclienttuns" ;;
    *"ppid= -p"*) echo "1" ;;
  esac
}
curl() { echo "* proxy trace" >&2; printf '%s' "$CURL_META"; return "$CURL_EC"; }

@test "parse_scutil_proxy: прокси Happ (HTTP+HTTPS 127.0.0.1:10809) и исключения" {
  run parse_scutil_proxy < "$FIXTURES/scutil_proxy_happ.txt"
  [ "$status" -eq 0 ]
  [[ "$output" == *"http|127.0.0.1|10809"* ]]
  [[ "$output" == *"https|127.0.0.1|10809"* ]]
  [[ "$output" == *"exception|*.local"* ]]
  [[ "$output" == *"exception|169.254/16"* ]]
  [[ "$output" != *"socks|"* ]]
  [[ "$output" != *"pac|"* ]]
}

@test "parse_scutil_proxy: вложенный __SCOPED__ не подменяет верхний уровень" {
  run parse_scutil_proxy <<'EOF'
<dictionary> {
  HTTPSEnable : 0
  __SCOPED__ : <dictionary> {
    en0 : <dictionary> {
      HTTPSEnable : 1
      HTTPSProxy : 10.0.0.1
      HTTPSPort : 3128
    }
  }
}
EOF
  [ -z "$output" ]
}

@test "parse_scutil_proxy: SOCKS и PAC" {
  run parse_scutil_proxy <<'EOF'
<dictionary> {
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:7890/pac
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}
EOF
  [[ "$output" == *"socks|127.0.0.1|7891"* ]]
  [[ "$output" == *"pac|http://127.0.0.1:7890/pac"* ]]
}

@test "select_https_proxy: HTTPS важнее SOCKS, один HTTP-прокси для https не используется" {
  [ "$(printf 'socks|h|1\nhttps|h|2\n' | select_https_proxy)" = "https|h|2" ]
  [ "$(printf 'http|h|3\nsocks|h|1\n' | select_https_proxy)" = "socks|h|1" ]
  [ -z "$(printf 'http|h|3\n' | select_https_proxy)" ]
}

@test "proxy_exception_matches: glob, суффикс с точкой, точное имя; CIDR к имени не применяется" {
  proxy_exception_matches help.crpt.ru $'*.local\n*.crpt.ru'
  proxy_exception_matches Help.CRPT.ru '.crpt.ru'
  proxy_exception_matches help.crpt.ru 'help.crpt.ru'
  ! proxy_exception_matches help.crpt.ru $'*.local\n169.254/16'
  ! proxy_exception_matches help.crpt.ru 'crpt.ru'
  ! proxy_exception_matches help.crpt.ru ''
}

@test "parse_utun_owners: unit N из utun_control -> utun(N-1)" {
  run parse_utun_owners <<'EOF'
ngateclie 5315 root 9u systm 0x1 0t0 [ctl com.apple.net.utun_control id 9 unit 5]
openvpn   777  root 5u systm 0x2 0t0 [ctl com.apple.net.utun_control id 9 unit 6]
Safari    100  user 3u IPv4 0x3 0t0 TCP 1.2.3.4:443
EOF
  [ "${lines[0]}" = "utun4|5315|ngateclie" ]
  [ "${lines[1]}" = "utun5|777|openvpn" ]
  [ "${#lines[@]}" -eq 2 ]
}

@test "detect_route_overlaps: одна сеть на двух utun -> конфликт; ifscope-маршруты не считаются" {
  run detect_route_overlaps <<'EOF'
default            192.168.64.1       UGScg                 en0
default            10.8.0.1           UGScIg              utun5
10.3.32/24         10.248.0.1         UGSc                utun4
10.3.32/24         10.8.0.1           UGSc                utun5
EOF
  [ "$output" = "10.3.32/24|utun4,utun5" ]
}

@test "vpn_app_hint: Happ, NGate, неизвестный процесс" {
  [ "$(vpn_app_hint happd)" = "Happ" ]
  [ "$(vpn_app_hint ngateclienttuns)" = "CryptoPro NGate" ]
  [ -z "$(vpn_app_hint mysteryd)" ]
}

@test "Happ-прокси + NGate: напрямую работает, через прокси нет -> причина «Наложение туннелей»" {
  run_tunnel_overlay_check help.crpt.ru
  [ "$PROXY_E2E_VERDICT" = "FAIL" ]
  has_fact overlay proxy_tunnel_overlay yes
  has_fact overlay proxy_captures_vpn_target yes
  [ "$(fact_value overlay proxy_probe_note)" = "proxy_refused_connect_502" ]
  [ "${#CAUSES[@]}" -eq 1 ]
  [[ "${CAUSES[0]}" == *"Наложение туннелей"* ]]
  [[ "${CAUSES[0]}" == *"127.0.0.1:10809"* ]]
  [[ "${CAUSES[0]}" == *"[Happ]"* ]]
  [[ "${CAUSES[0]}" == *"utun4"* ]]
  [[ "${CAUSES[0]}" == *"CryptoPro NGate"* ]]
  [[ "${CAUSES[0]}" == *'"*.crpt.ru"'* ]]
  [[ "${CAUSES[0]}" == *'networksetup -setproxybypassdomains "Ethernet" "*.local" "169.254/16" "*.crpt.ru"'* ]]
  grep -q '^utun_owner utun4: ngateclienttuns (PID 5315) \[CryptoPro NGate\]' "$OUT"
  grep -q '^system_proxy=https 127.0.0.1:10809 owner=xray (PID 2926, родитель happd) \[Happ\]' "$OUT"
  grep -q '^proxy_tunnel_overlay=yes' "$OUT"
}

@test "оверлей попадает в гипотезы с высокой уверенностью" {
  run_tunnel_overlay_check help.crpt.ru
  HYPOTHESES=()
  build_hypotheses
  top="$(printf '%s\n' "${HYPOTHESES[@]}" | sort -t'|' -k1,1nr | head -1)"
  IFS='|' read -r score layer _ <<< "$top"
  [ "$layer" = "overlay" ]
  [ "$(confidence_label "$score")" = "HIGH" ]
}

@test "через прокси тоже работает -> заметка, а не проблема" {
  CURL_EC=0
  CURL_META="200|0.001|0.2|200"
  run_tunnel_overlay_check help.crpt.ru
  [ "$PROXY_E2E_VERDICT" = "PASS" ]
  [ "${#CAUSES[@]}" -eq 0 ]
  [[ "${NOTES[*]}" == *"через системный прокси 127.0.0.1:10809"*"этот путь работает"* ]]
  ! has_fact overlay proxy_tunnel_overlay yes
}

@test "домен в исключениях прокси -> пробу через прокси не запускаем" {
  SCUTIL_PROXY_RAW="$(awk '{print} /169\.254\/16/{print "    2 : *.crpt.ru"}' "$FIXTURES/scutil_proxy_happ.txt")"
  run_tunnel_overlay_check help.crpt.ru
  [ "$PROXY_E2E_VERDICT" = "not_run" ]
  has_fact overlay domain_in_proxy_exceptions yes
  [ "${#CAUSES[@]}" -eq 0 ]
  grep -q 'reason=domain_in_exceptions' "$OUT"
}

@test "прокси не включён -> ни причин, ни пробы" {
  SCUTIL_PROXY_RAW=$'<dictionary> {\n  HTTPEnable : 0\n}'
  run_tunnel_overlay_check help.crpt.ru
  [ "$PROXY_E2E_VERDICT" = "not_run" ]
  [ "${#CAUSES[@]}" -eq 0 ]
  grep -q '^system_proxy=none' "$OUT"
}

@test "DNS из туннеля utun4, а трафик ушёл в utun5 -> конфликт маршрутов между туннелями" {
  SCUTIL_PROXY_RAW=$'<dictionary> {\n  HTTPEnable : 0\n}'
  ROUTE_TARGET_IFACE="utun5"
  E2E_VERDICT="FAIL"
  run_tunnel_overlay_check help.crpt.ru
  has_fact overlay dns_route_mismatch yes
  has_fact overlay dns_route_mismatch_kind other_tunnel
  [[ "${CAUSES[0]}" == *"Наложение туннелей"*"utun4"*"utun5"* ]]
}

@test "DNS через VPN, а маршрута в VPN нет (уходит в en0) -> отдельная причина" {
  SCUTIL_PROXY_RAW=$'<dictionary> {\n  HTTPEnable : 0\n}'
  ROUTE_TARGET_IFACE="en0"
  E2E_VERDICT="FAIL"
  run_tunnel_overlay_check help.crpt.ru
  has_fact overlay dns_route_mismatch_kind no_vpn_route
  [[ "${CAUSES[0]}" == *"маршрута в VPN до 10.200.60.201 нет"* ]]
}

@test "публичный адрес при DNS из VPN — не конфликт (обычный full-DNS + split-route)" {
  SCUTIL_PROXY_RAW=$'<dictionary> {\n  HTTPEnable : 0\n}'
  sed -i.bak 's/10\.200\.60\.201/93.184.216.34/g' "$FACTS_FILE"; rm -f "$FACTS_FILE.bak"
  ROUTE_TARGET_IFACE="en0"
  run_tunnel_overlay_check example.com
  has_fact overlay dns_route_mismatch no
  [ "${#CAUSES[@]}" -eq 0 ]
}

@test "итоговая классификация: оверлей -> tunnel_overlay_proxy_bypasses_vpn и «ЧАСТИЧНО ПРОЙДЕН»" {
  source_fns render_dual_mode_sections proxy_partial_status
  run_tunnel_overlay_check help.crpt.ru
  printf '%s\n' $'1\tresolver\tsystem_resolver_ok\tyes\ttest' $'1\te2e\tresolve_phase\tok\ttest' \
    $'1\te2e\tconnect_phase\tok\ttest' $'1\te2e\ttls_phase\tok\ttest' >> "$FACTS_FILE"
  TEST_DOMAIN=help.crpt.ru TEST_DOMAIN_QUERY=help.crpt.ru
  SCOPED_OK_UTUN=1 SCOPED_OK_NONUTUN=0 SCOPED_TESTED=1 SCOPED_OK=1 SCOPED_FAIL=0 SCOPED_BEST_PATH=x
  EXTERNAL_PROBE_SKIPPED=1
  render_dual_mode_sections
  [ "$PRIMARY_CLASSIFICATION" = "tunnel_overlay_proxy_bypasses_vpn" ]
  [ "$MOST_LIKELY_LAYER" = "overlay" ]
  grep -q '^PROXY_E2E_VERDICT=FAIL' "$OUT"
  grep -q '^HUMAN_STATUS=ТЕСТ ЧАСТИЧНО ПРОЙДЕН: напрямую (ping/host/curl) хост доступен, но не через системный прокси 127.0.0.1:10809' "$OUT"
}

# --- Pritunl (OpenVPN, utun6) + NGate (utun7): DNS-наложение из реального отчёта ---
pritunl_ngate_setup() {
  SCUTIL_DNS_RAW="$(cat "$FIXTURES/scutil_dns_pritunl_ngate.txt")"
  SCUTIL_PROXY_RAW=$'<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n  FTPPassive : 1\n}'
  E2E_VERDICT="FAIL"
  LSOF_ALL=$'pritunl-o 7423 root 6u systm 0x1 0t0 [ctl com.apple.net.utun_control id 9 unit 7]\nngateclie 516 root 9u systm 0x2 0t0 [ctl com.apple.net.utun_control id 9 unit 8]'
  ROUTE_TARGET_IFACE="utun7"
  ROUTE_DNS_IFACE="utun7"
  NETSTAT_OUT=$'default            192.168.1.1        UGScg                 en0\n10.200.60.201      10.248.0.1         UGHS                utun7\n10.30/22           192.168.232.1      UGSc                utun6\n192.168.232        192.168.232.11     UGSc                utun6'
  printf '%s\n' \
    $'1\troute\tutun_iface\tiface=utun6;state=UP+RUNNING;ip=192.168.232.11;rfc19818=no\ttest' \
    $'1\troute\tutun_iface\tiface=utun7;state=UP+RUNNING;ip=10.248.7.129;rfc19818=no\ttest' \
    $'1\tresolver\tdns_server_probe\tserver=10.200.60.241;rr=A;result=ok;reason=NOERROR;answers=1;ips=10.200.60.201\ttest' \
    $'1\tresolver\tdns_server_probe\tserver=10.200.60.242;rr=A;result=ok;reason=NOERROR;answers=1;ips=10.200.60.201\ttest' \
    $'1\tresolver\tdns_server_probe\tserver=2001:4860:4860::8888;rr=A;result=fail;reason=TIMEOUT;answers=0;ips=\ttest' \
    $'1\tresolver\tdns_server_probe\tserver=8.8.8.8;rr=A;result=fail;reason=NXDOMAIN;answers=0;ips=\ttest' \
    $'1\tresolver\tdns_server_probe\tserver=80.58.61.250;rr=A;result=fail;reason=NXDOMAIN;answers=0;ips=\ttest' \
    $'1\tresolver\tsystem_probe\trr=A;result=fail;reason=NXDOMAIN;answers=0;ips=\ttest' \
    $'1\tresolver\tsystem_resolver_ok\tno\ttest' \
    $'1\te2e\tremote_ip\tn/a\ttest' \
    $'1\te2e\tverdict\tFAIL\ttest' > "$FACTS_FILE"
}
ps_pritunl() {
  case "$*" in
    *"comm= -p 7423"*) echo "/Applications/Pritunl.app/Contents/Resources/pritunl-openvpn" ;;
    *"comm= -p 516"*) echo "/opt/ngate/ngateclienttuns" ;;
    *) echo "1" ;;
  esac
}

@test "parse_scutil_resolvers + effective_resolver_for: первым стоит резолвер без домена с меньшим order" {
  parsed="$(parse_scutil_resolvers < "$FIXTURES/scutil_dns_pritunl_ngate.txt")"
  [[ "$parsed" == *"main|1|-|102600|-|2001:4860:4860::8888,8.8.8.8|"* ]]
  [[ "$parsed" == *"scoped|2|utun7|-|-|10.200.60.241,10.200.60.242|"* ]]
  eff="$(printf '%s\n' "$parsed" | effective_resolver_for help.crpt.ru)"
  [ "$(printf '%s' "$eff" | cut -d'|' -f2)" = "1" ]
  # Резолвер с совпавшим доменом важнее порядка.
  eff="$(printf '%s\n%s\n' "$parsed" "main|9|-|500000|crpt.ru|10.1.1.1|Supplemental" | effective_resolver_for help.crpt.ru)"
  [ "$(printf '%s' "$eff" | cut -d'|' -f2)" = "9" ]
}

@test "attribute_resolver_iface: свой scoped-двойник, маршрут к NS, единственный туннель без DNS" {
  parsed="$(parse_scutil_resolvers < "$FIXTURES/scutil_dns_pritunl_ngate.txt")"
  route() { echo "  interface: en0"; }
  r2="$(printf '%s\n' "$parsed" | awk -F'|' '$1=="main"&&$2=="2"')"
  r1="$(printf '%s\n' "$parsed" | awk -F'|' '$1=="main"&&$2=="1"')"
  [ "$(attribute_resolver_iface "$r2" "$parsed" $'utun6\nutun7')" = "utun7" ]
  [ "$(attribute_resolver_iface "$r1" "$parsed" $'utun6\nutun7')" = "~utun6" ]
  [ "$(attribute_resolver_iface "$r1" "$parsed" $'utun5\nutun6\nutun7')" = "-" ]
  route() { echo "  interface: utun9"; }
  [ "$(attribute_resolver_iface "$r1" "$parsed" $'utun6\nutun7')" = "utun9" ]
}

@test "Pritunl + NGate: DNS Pritunl перехватывает резолвинг -> Pritunl «мешает», NGate «оставить»" {
  pritunl_ngate_setup
  ps() { ps_pritunl "$@"; }
  run_tunnel_overlay_check help.crpt.ru
  grep -q '^effective_resolver=#1 .*owner=~utun6 answers_domain=no' "$OUT"
  [ "$(fact_value overlay tunnel_role | cut -d'|' -f1)" != "" ]
  awk -F'\t' '$3=="tunnel_role"{print $4}' "$FACTS_FILE" | grep -q '^utun6|conflict|pritunl-openvpn (PID 7423) \[Pritunl\]|dns$'
  awk -F'\t' '$3=="tunnel_role"{print $4}' "$FACTS_FILE" | grep -q '^utun7|needed|ngateclienttuns (PID 516) \[CryptoPro NGate\]|$'
  [[ "${CAUSES[*]}" == *"Наложение туннелей (DNS)"*"туннеля Pritunl (utun6)"*"order 102600"*"Оставить: CryptoPro NGate (utun7)"*"pull-filter ignore"* ]]
  [ "$(fact_value overlay keep)" = "CryptoPro NGate (utun7)" ]
}

@test "Pritunl + NGate: гипотеза overlay наверху и классификация tunnel_overlay_dns_conflict" {
  pritunl_ngate_setup
  ps() { ps_pritunl "$@"; }
  run_tunnel_overlay_check help.crpt.ru
  HYPOTHESES=()
  build_hypotheses
  top="$(printf '%s\n' "${HYPOTHESES[@]}" | sort -t'|' -k1,1nr | head -1)"
  IFS='|' read -r score layer _ <<< "$top"
  [ "$layer" = "overlay" ]
  [ "$(confidence_label "$score")" != "LOW" ]
  source_fns render_dual_mode_sections proxy_partial_status
  TEST_DOMAIN=help.crpt.ru TEST_DOMAIN_QUERY=help.crpt.ru
  SCOPED_OK_UTUN=1 SCOPED_OK_NONUTUN=0 SCOPED_TESTED=1 SCOPED_OK=1 SCOPED_FAIL=0 SCOPED_BEST_PATH=x
  EXTERNAL_PROBE_SKIPPED=1
  render_dual_mode_sections
  [ "$PRIMARY_CLASSIFICATION" = "tunnel_overlay_dns_conflict" ]
}

@test "два туннеля без конфликта -> оба «не влияет/оставить», причин нет" {
  pritunl_ngate_setup
  ps() { ps_pritunl "$@"; }
  # NGate-DNS стоит первым: системный резолвер домен находит.
  SCUTIL_DNS_RAW="$(sed 's/order    : 102600/order    : 104000/' "$FIXTURES/scutil_dns_pritunl_ngate.txt")"
  sed -i.bak 's/system_resolver_ok\tno/system_resolver_ok\tyes/; s/e2e\tverdict\tFAIL/e2e\tverdict\tPASS/' "$FACTS_FILE"; rm -f "$FACTS_FILE.bak"
  E2E_VERDICT="PASS"
  run_tunnel_overlay_check help.crpt.ru
  [ "${#CAUSES[@]}" -eq 0 ]
  has_fact overlay arbitration_conflict no
  awk -F'\t' '$3=="tunnel_role"{print $4}' "$FACTS_FILE" | grep -q '^utun6|neutral|'
  awk -F'\t' '$3=="tunnel_role"{print $4}' "$FACTS_FILE" | grep -q '^utun7|needed|'
}
