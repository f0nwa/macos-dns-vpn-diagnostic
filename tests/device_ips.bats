#!/usr/bin/env bats
# Проверяет согласие на сбор отчёта, разбор локальных IPv4/IPv6 интерфейсов
# (включая APIPA 169.254.x.x) и определение внешнего IP через российский и
# глобальный пулы (напрямую и через системный прокси).

load 'lib/extract'

SCRIPT_BASH="${SCRIPT_BASH:-/bin/bash}"

setup() {
  source_fns \
    emit_fact has_fact fact_value \
    parse_ifconfig_ips ip_is_apipa ip_is_private extract_valid_ip \
    probe_external_ip_pool run_external_ip_probes print_device_ips
  OUT="$(mktemp)"
  FACTS_FILE="$(mktemp)"
  NOTES=()
  add_note() { NOTES+=("$1"); }
  FLAG_NO_EXTERNAL_DNS=0
  PROXY_URL=""
  PROXY_ENDPOINT=""
  # Простые заглушки оформления консоли для print_device_ips.
  title() { printf '== %s ==\n' "$*"; }
  info() { printf '  • %s\n' "$*"; }
  warn() { printf '  ! %s\n' "$*"; }
}

teardown() {
  rm -f "$OUT" "$FACTS_FILE"
}

@test "parse_ifconfig_ips: извлекает IPv4, глобальный и link-local IPv6, пропускает lo0 и выключенные" {
  local sample
  sample="$(cat <<'EOF'
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
	inet6 ::1 prefixlen 128
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet6 fe80::1a2b:3c4d:5e6f:7a8b%en0 prefixlen 64 secured scopeid 0xe
	inet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255
	inet6 2001:db8:1::42 prefixlen 64 autoconf secured
en1: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.99.10 netmask 0xffffff00
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
	inet 10.8.0.2 --> 10.8.0.1 netmask 0xffffffff
	inet6 fe80::abcd%utun4 prefixlen 64 scopeid 0x14
EOF
)"
  run bash -c 'source_fns() { :; }; '"$(extract_fn parse_ifconfig_ips)"$'\nprintf "%s\n" "$1" | parse_ifconfig_ips' _ "$sample"
  [ "$status" -eq 0 ]
  [[ "$output" == *"en0"$'\t'"192.168.1.42"$'\t'"2001:db8:1::42"$'\t'"fe80::1a2b:3c4d:5e6f:7a8b"* ]]
  [[ "$output" == *"utun4"$'\t'"10.8.0.2"$'\t'"none"$'\t'"fe80::abcd"* ]]
  [[ "$output" != *"lo0"* ]]
  [[ "$output" != *"en1"* ]]
}

@test "ip_is_apipa: распознаёт 169.254.x.x и не срабатывает на обычные адреса" {
  ip_is_apipa "169.254.12.34"
  ! ip_is_apipa "192.168.1.10"
  ! ip_is_apipa "10.0.0.5"
  ! ip_is_apipa "none"
}

@test "extract_valid_ip: поддерживает plain-text, JSON-строку, Cloudflare trace и IPv6" {
  [ "$(extract_valid_ip $'104.28.227.186\r\n')" = "104.28.227.186" ]
  [ "$(extract_valid_ip '"195.208.1.2"')" = "195.208.1.2" ]
  [ "$(extract_valid_ip $'fl=123\nh=1.1.1.1\nip=160.202.65.232\ncolo=MIA')" = "160.202.65.232" ]
  [ "$(extract_valid_ip '2001:db8::1')" = "2001:db8::1" ]
  ! extract_valid_ip '<html><body>403 Forbidden</body></html>'
  ! extract_valid_ip '999.1.1.1'
  ! extract_valid_ip ''
}

@test "probe_external_ip_pool: перебирает до первого валидного IP и не трогает остальные" {
  local calls_file
  calls_file="$(mktemp)"
  external_ip_fetch_url() {
    printf '%s\n' "$1" >> "$calls_file"
    case "$1" in
      https://fail.example) return 28 ;;
      https://html.example) printf '<html>captcha</html>'; return 0 ;;
      https://ok.example) printf '"195.208.10.20"'; return 0 ;;
      https://never.example) printf '1.1.1.1'; return 0 ;;
    esac
  }

  run probe_external_ip_pool ru "" "https://fail.example" "https://html.example" "https://ok.example" "https://never.example"
  [ "$status" -eq 0 ]
  [[ "$output" == *"attempt|ru|https://fail.example|fail|curl_exit_28"* ]]
  [[ "$output" == *"attempt|ru|https://html.example|fail|invalid_ip_response"* ]]
  [[ "$output" == *"attempt|ru|https://ok.example|ok|195.208.10.20"* ]]
  [[ "$output" == *"result|ru|195.208.10.20|https://ok.example"* ]]
  ! grep -q 'never.example' "$calls_file"
  rm -f "$calls_file"
}

@test "run_external_ip_probes: пропускает запросы при --no-external-dns" {
  FLAG_NO_EXTERNAL_DNS=1
  run_external_ip_probes
  grep -q '>> EXTERNAL_IP' "$OUT"
  grep -q 'skipped=yes reason=disabled_by_flag' "$OUT"
  has_fact ip external_ip_skipped yes
}

@test "run_external_ip_probes: после localhost берёт следующий адрес и не сообщает о раздельной маршрутизации" {
  external_ip_fetch_url() {
    case "$1" in
      *yandex.ru*) printf '"127.0.0.1"\n' ;;
      *1.1.1.1*) printf 'ip=203.0.113.9\n' ;;
      *) printf '203.0.113.9\n' ;;
    esac
  }
  run_external_ip_probes
  grep -q '^direct_ru_ip=203.0.113.9 source=https://2ip.ru$' "$OUT"
  grep -q '^direct_split=no$' "$OUT"
  ! grep -Fq '127.0.0.1' "$OUT"
  [ "${#NOTES[@]}" -eq 0 ]
}

@test "run_external_ip_probes: одни локальные ответы не дают внешнего IP напрямую и через прокси" {
  PROXY_URL="http://127.0.0.1:10809"
  external_ip_fetch_url() {
    case "$1" in
      *yandex.ru*) printf '127.0.0.2\n' ;;
      *2ip.ru*) printf '0:0:0:0:0:0:0:1\n' ;;
      *.ru*) printf '::1\n' ;;
      *) printf 'ip=203.0.113.9\n' ;;
    esac
  }
  run_external_ip_probes
  has_fact ip external_direct_ru none
  has_fact ip external_proxy_ru none
  grep -q '^direct_split=unknown$' "$OUT"
  [ "${#NOTES[@]}" -eq 0 ]
}

@test "run_external_ip_probes: фиксирует split-маршрутизацию (РФ != глобальный) и отличие через прокси" {
  PROXY_URL="http://127.0.0.1:10809"
  PROXY_ENDPOINT="127.0.0.1:10809"
  external_ip_fetch_url() {
    local url="$1" proxy="$2"
    if [ -n "$proxy" ]; then
      printf '198.51.100.77\n'
      return 0
    fi
    case "$url" in
      *yandex.ru*) printf '"195.208.1.5"\n'; return 0 ;;
      *1.1.1.1*) printf 'fl=1\nip=203.0.113.9\n'; return 0 ;;
      *) return 7 ;;
    esac
  }

  run_external_ip_probes
  grep -q 'direct_ru_ip=195.208.1.5' "$OUT"
  grep -q 'direct_global_ip=203.0.113.9' "$OUT"
  grep -q 'direct_split=yes' "$OUT"
  grep -q 'proxy_global_ip=198.51.100.77' "$OUT"
  grep -q 'proxy_differs_from_direct=yes' "$OUT"
  has_fact ip external_direct_split yes
  has_fact ip external_proxy_differs yes
  [ "${#NOTES[@]}" -eq 2 ]
}

@test "print_device_ips: показывает локальные, туннельные, внешние и прокси IP" {
  emit_fact route default_interface "en0" "route"
  emit_fact ip iface_addr "iface=en0;ipv4=192.168.1.42;ipv6=none;ipv6_ll=fe80::1" "ifconfig"
  emit_fact ip iface_addr "iface=utun4;ipv4=10.8.0.2;ipv6=none;ipv6_ll=fe80::2" "ifconfig"
  emit_fact ip iface_addr "iface=awdl0;ipv4=none;ipv6=none;ipv6_ll=fe80::3" "ifconfig"
  emit_fact ip external_ip_skipped "no" "enabled"
  emit_fact ip external_direct_ru "195.208.1.5" "https://yandex.ru/internet/api/v0/ip"
  emit_fact ip external_direct_global "203.0.113.9" "https://1.1.1.1/cdn-cgi/trace"
  emit_fact ip external_proxy_ru "198.51.100.77" "https://yandex.ru/internet/api/v0/ip"
  emit_fact ip external_proxy_global "198.51.100.77" "https://1.1.1.1/cdn-cgi/trace"
  PROXY_ENDPOINT="127.0.0.1:10809"

  run print_device_ips
  [ "$status" -eq 0 ]
  [[ "$output" == *"IP-адреса устройства"* ]]
  [[ "$output" == *"en0 (маршрут по умолчанию): 192.168.1.42"* ]]
  [[ "$output" == *"utun4 (туннель): 10.8.0.2"* ]]
  [[ "$output" != *"awdl0"* ]]
  [[ "$output" == *"195.208.1.5 / 203.0.113.9"* ]]
  [[ "$output" == *"127.0.0.1:10809): 198.51.100.77"* ]]
}

@test "согласие на сбор отчёта: при отказе (н) скрипт выходит с кодом 0 и не создаёт файл отчёта" {
  local report_path
  report_path="$(mktemp -u)/declined_report.txt"
  mkdir -p "$(dirname "$report_path")"

  run env DNS_DIAG_NO_TTY=1 timeout 10 "$SCRIPT_BASH" "$SCRIPT_UNDER_TEST" --domain=example.com --output="$report_path" <<< "н"
  [ "$status" -eq 0 ]
  [[ "$output" == *"Какие данные будут собраны в отчёт"* ]]
  [[ "$output" == *"Отменено: файл отчёта не создан"* ]]
  [ ! -e "$report_path" ]
  rmdir "$(dirname "$report_path")" 2>/dev/null || true
}
