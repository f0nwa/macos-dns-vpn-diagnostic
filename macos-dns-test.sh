#!/bin/bash
# Description: Полная диагностика DNS/VPN/Proxy на macOS с классификацией причин и e2e-проверкой.
# Author: f0nwa
# Last Modified: 2026-12-30

set -u

SCRIPT_VERSION="2026-12-30"

# Язык интерфейса и отчёта: DNS_DIAG_LANG=ru|en|zh|tr|es|de, иначе по языку macOS (по умолчанию en).
# tx "english" "русский" оставлен для обратной совместимости; все строки идут через txm <key> [args...].
LANG_UI=en
detect_lang() {
  local first="" home=""
  case "${DNS_DIAG_LANG:-}" in
    ru*|RU*) LANG_UI="ru"; return 0 ;;
    en*|EN*) LANG_UI="en"; return 0 ;;
    zh*|ZH*) LANG_UI="zh"; return 0 ;;
    tr*|TR*) LANG_UI="tr"; return 0 ;;
    es*|ES*) LANG_UI="es"; return 0 ;;
    de*|DE*) LANG_UI="de"; return 0 ;;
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
    ru*) LANG_UI="ru" ;;
    zh*) LANG_UI="zh" ;;
    tr*) LANG_UI="tr" ;;
    es*) LANG_UI="es" ;;
    de*) LANG_UI="de" ;;
    *) LANG_UI="en" ;;
  esac
}
tx() {
  if [ "$LANG_UI" = "ru" ]; then printf '%s' "$2"; else printf '%s' "$1"; fi
}
I18N_TPL=""
# >>> I18N_CATALOG_BEGIN
# Автосгенерировано scripts/build-i18n.py из locales/*.tsv. Не редактируйте вручную.
# shellcheck disable=SC2088
i18n_en() {
  case "$1" in
    m001) I18N_TPL='Unknown argument: %s (see --help)' ;;
    m002) I18N_TPL='Integrity check failed. Aborting (--verify-integrity).' ;;
    m003) I18N_TPL='Integrity check passed (checksums.txt).' ;;
    m004) I18N_TPL='scripts/integrity-lib.sh not found next to the script: --verify-integrity is unavailable in this run mode (for example, with curl | bash).' ;;
    m005) I18N_TPL='Administrator rights required' ;;
    m006) I18N_TPL='You will now be asked for the local password of your macOS account (the one you use to log in).' ;;
    m007) I18N_TPL='Characters are not shown while you type, this is normal. Press Enter when done.' ;;
    m008) I18N_TPL='Mac account password: ' ;;
    m009) I18N_TPL='Could not obtain a sudo session in advance. You may be asked for the password again during the diagnostics.' ;;
    m010) I18N_TPL='yes (auto, --yes)' ;;
    m011) I18N_TPL='Please answer y or n.' ;;
    m012) I18N_TPL='DNS server %s does not resolve %s (A): %s' ;;
    m013) I18N_TPL='%s resolves only through the VPN (utun); other DNS servers do not know it: expected for split DNS: %s' ;;
    m014) I18N_TPL='DNS servers do not know %s (NXDOMAIN/NODATA), but the system resolver resolves it: expected for split DNS: %s' ;;
    m015) I18N_TPL='parent' ;;
    m016) I18N_TPL='disable taking DNS servers from this VPN in its profile (OpenVPN: pull-filter ignore "dhcp-option DNS"), or ask its admin to push DNS only for its own domains' ;;
    m017) I18N_TPL='remove the DNS = line from the [Interface] section of the tunnel' ;;
    m018) I18N_TPL='tailscale set --accept-dns=false' ;;
    m019) I18N_TPL='turn off DNS interception / fake-ip in the client or add a direct DNS rule for the domain' ;;
    m020) I18N_TPL='add a direct rule for the domain and the private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) in the client routing' ;;
    m021) I18N_TPL='exclude this network from the tunnel (split tunneling) or stop sending all traffic through it' ;;
    m022) I18N_TPL='configure split tunneling / split DNS in it only for its own networks' ;;
    m023) I18N_TPL=' (the resolver is attributed to this tunnel indirectly: it is the only VPN tunnel without its own DNS)' ;;
    m024) I18N_TPL='system proxy' ;;
    m025) I18N_TPL='the needed tunnel' ;;
    m026) I18N_TPL='the needed tunnel' ;;
    m027) I18N_TPL='Tunnel overlay (DNS): the system resolver asks %s of %s%s first (order %s), and it does not know %s. The DNS of %s knows it but is not reached. Keep: %s. %s: disconnect it while working with %s, or %s.' ;;
    m028) I18N_TPL='unknown (lsof gave no utun_control sockets)' ;;
    m029) I18N_TPL='remote proxy' ;;
    m030) I18N_TPL='unknown (nobody found listening on the port)' ;;
    m031) I18N_TPL='Tunnel overlay: %s is resolved by the DNS of tunnel %s%s, but traffic to %s goes into another tunnel %s%s. Disconnect one of the clients or exclude this network from the second tunnel (split tunneling).' ;;
    m032) I18N_TPL='%s is resolved by the VPN DNS (%s), but there is no VPN route to %s: traffic goes via %s past the tunnel' ;;
    m033) I18N_TPL='service' ;;
    m034) I18N_TPL='Proxy auto-configuration (PAC) is enabled: %s. The browser path depends on the PAC script; the script does not evaluate it. Check manually whether %s goes DIRECT in it.' ;;
    m035) I18N_TPL='System proxy %s (%s) is enabled, but %s is in its exceptions: browsers go directly' ;;
    m036) I18N_TPL='Browsers reach %s through the system proxy %s (%s): this path works' ;;
    m037) I18N_TPL='Tunnel overlay: %s (%s) is reachable only through tunnel %s%s, but browsers send requests to the system proxy %s (%s), which takes them past this tunnel. Directly (ping/host/curl) the host opens, through the proxy it does not (%s). Fix: in the proxy client add a direct rule for the domain %s (a rule by domain, not only by IP), or add it to the proxy exceptions: %s (the client may overwrite this on reconnect), or turn off the system proxy of that client while working with the VPN.' ;;
    m038) I18N_TPL='System proxy %s (%s) does not pass https://%s (%s), while directly the host works: browsers will not open it. Add the domain to the proxy exceptions or a direct rule in the client: %s' ;;
    m039) I18N_TPL='System proxy is enabled: %s (%s); via the proxy: %s' ;;
    m040) I18N_TPL='TEST PARTIALLY PASSED: the host is reachable directly (ping/host/curl), but not through the system proxy %s used by browsers' ;;
    m041) I18N_TPL='DNS tools returned NXDOMAIN but the e2e resolve succeeded: possible IDN/resolver mismatch (query=%s)' ;;
    m042) I18N_TPL='TEST PASSED: the host is reachable, TLS and HTTP are fine' ;;
    m043) I18N_TPL='TEST PARTIALLY PASSED: the host is reachable, but the TLS certificate failed the trust check' ;;
    m044) I18N_TPL='TEST FAILED: there are problems with reachability, resolving or TLS' ;;
    m045) I18N_TPL='SpoofDPI (local HTTP proxy)' ;;
    m046) I18N_TPL='brew services stop spoofdpi (and turn off the system proxy on 127.0.0.1)' ;;
    m047) I18N_TPL='ByeDPI (ciadpi, local SOCKS proxy)' ;;
    m048) I18N_TPL='stop ciadpi/ByeDPI and remove the SOCKS proxy from the network settings' ;;
    m049) I18N_TPL='If you denied the prompt earlier, macOS will not ask again. If there was no prompt, the folder is protected by the system. In both cases: System Settings → Privacy & Security → Full Disk Access → enable %s and run the script again (to reset past decisions: tccutil reset All%s)' ;;
    m050) I18N_TPL='denied: ... and %s more' ;;
    m051) I18N_TPL='%s; ... (%s in total)' ;;
    m052) I18N_TPL='Step 7/12 (app configs): macOS denied access to folders: %s. VPN/proxy configs were not searched in them. %s' ;;
    m053) I18N_TPL='The config search is incomplete; this is noted in the report.' ;;
    m054) I18N_TPL='macOS denied access to folders (%s):' ;;
    m055) I18N_TPL='  ... and %s more (see the report)' ;;
    m056) I18N_TPL='macOS shows no prompt for these folders: access is granted manually via '\''Full Disk Access'\'' for %s.' ;;
    m057) I18N_TPL='Open System Settings and grant access now?' ;;
    m058) I18N_TPL='1. In the window that opened, enable %s (if it is not listed: '\''+'\'' > Applications > Utilities > %s).' ;;
    m059) I18N_TPL='2. If macOS offers to quit %s, choose '\''Later'\'', otherwise the diagnostics will be interrupted.' ;;
    m060) I18N_TPL='3. Come back here and press Enter.' ;;
    m061) I18N_TPL='Press Enter when access is granted (or to continue without it)... ' ;;
    m062) I18N_TPL='Access granted, the config search completed in full.' ;;
    m063) I18N_TPL='Access is not active yet. The permission applies after %s is restarted: restart it and run the script again.' ;;
    m064) I18N_TPL='The report is highlighted in Finder: you can drag it into a messenger or an email.' ;;
    m065) I18N_TPL=', PF: %s %s in anchor %s' ;;
    m066) I18N_TPL='DPI bypass %s is active (signs: %s%s): it intercepts outgoing traffic and may send it around the VPN tunnel. Stop it: %s' ;;
    m067) I18N_TPL='DPI bypass %s is installed (signs: %s) but not active now. If problems appear after it starts, stop it: %s' ;;
    m068) I18N_TPL='%s %s in anchor %s' ;;
    m069) I18N_TPL='PF redirects outgoing traffic (%s): packets may bypass the VPN / routing table' ;;
    m070) I18N_TPL='Independent external resolvers do not know %s while the system resolver returns only private addresses (%s): this is an internal domain, so a failure from outside is expected' ;;
    m071) I18N_TPL='tcpdump: no DNS/mDNS/LLMNR traffic (or time limit of %ss)' ;;
    m072) I18N_TPL='no nameserver found in scutil' ;;
    m073) I18N_TPL='system resolver does not respond' ;;
    m074) I18N_TPL='all DNS servers do not respond' ;;
    m075) I18N_TPL='a /etc/resolver scope applies to the domain' ;;
    m076) I18N_TPL='domain is present in /etc/hosts' ;;
    m077) I18N_TPL='counter-evidence: system resolver succeeded' ;;
    m078) I18N_TPL='default route via utun' ;;
    m079) I18N_TPL='utun with an address from 198.18/15 found' ;;
    m080) I18N_TPL='active utun interfaces present' ;;
    m081) I18N_TPL='DNS servers respond directly but the system resolver fails' ;;
    m082) I18N_TPL='a local process listens on DNS port 53' ;;
    m083) I18N_TPL='system proxy is enabled' ;;
    m084) I18N_TPL='VPN/filtering network extensions are active' ;;
    m085) I18N_TPL='local interceptor coincides with resolver failure' ;;
    m086) I18N_TPL='PF is enabled' ;;
    m087) I18N_TPL='PF block/drop rules present' ;;
    m088) I18N_TPL='PF block events in the last hour' ;;
    m089) I18N_TPL='resolver(s) return a private/reserved IP instead of the public consensus (%s)' ;;
    m090) I18N_TPL='some resolvers answer with an IP different from the majority (%s)' ;;
    m091) I18N_TPL='answer mismatch is limited to VPN/utun paths' ;;
    m092) I18N_TPL='answer mismatch outside the VPN: likely the local network/ISP, not the VPN' ;;
    m093) I18N_TPL='independent external resolvers (not from the system configuration) do not resolve the domain either' ;;
    m094) I18N_TPL='DNS over UDP:53 to external resolvers fails but DoH (443) works: looks like selective blocking of the DNS port' ;;
    m095) I18N_TPL='independent resolvers respond normally but the system resolver does not: the problem is local' ;;
    m096) I18N_TPL='unknown' ;;
    m097) I18N_TPL='DPI bypass is active: %s' ;;
    m098) I18N_TPL='in anchor' ;;
    m099) I18N_TPL='PF redirects outgoing traffic: %s' ;;
    m100) I18N_TPL='DNS resolves the domain but the TCP connection cannot be established' ;;
    m101) I18N_TPL='the target address is private (%s): the resource is behind the VPN, while the intercepted traffic goes through the physical interface gateway' ;;
    m102) I18N_TPL='system proxy %s (%s) takes browser traffic, while the target address is routed into tunnel %s' ;;
    m103) I18N_TPL='directly the host opens, through the system proxy it does not (%s)' ;;
    m104) I18N_TPL='the name is resolved by the DNS of tunnel %s, but traffic to the address goes via %s' ;;
    m105) I18N_TPL='the DNS of another tunnel (%s) stands first in the resolver order and does not know the domain, while the needed tunnel'\''s DNS does' ;;
    m106) I18N_TPL='identical routes on several interfaces including utun' ;;
    m107) I18N_TPL='%s tunnels/proxies are active at the same time' ;;
    m108) I18N_TPL='Problem at the DNS configuration/resolver level' ;;
    m109) I18N_TPL='The name may fail to resolve even without explicit network blocks' ;;
    m110) I18N_TPL='DNS routing problem through VPN/utun' ;;
    m111) I18N_TPL='DNS queries may go through an unexpected interface' ;;
    m112) I18N_TPL='Local interception/modification of DNS traffic' ;;
    m113) I18N_TPL='A local agent may alter DNS/proxy behavior' ;;
    m114) I18N_TPL='Filtering policies (PF/firewall) affect DNS' ;;
    m115) I18N_TPL='DNS queries may be blocked by OS rules' ;;
    m116) I18N_TPL='sudo pfctl -a '\''<anchor>'\'' -sr and stop the software that loaded the anchor' ;;
    m117) I18N_TPL='A DPI bypass (zapret and similar) intercepts traffic and sends it around the VPN / routing table' ;;
    m118) I18N_TPL='TCP 80/443 to resources behind the VPN (and some external ones) hangs until timeout although DNS is fine' ;;
    m119) I18N_TPL='%s; then repeat the test' ;;
    m120) I18N_TPL='keep only one client connected' ;;
    m121) I18N_TPL='Tunnel overlay: two VPN/proxy clients compete for the same traffic' ;;
    m122) I18N_TPL='ping/host work, but the site does not open in the browser (or vice versa)' ;;
    m123) I18N_TPL='keep: %s; fix: %s' ;;
    m124) I18N_TPL='The problem is outside this machine: the domain is filtered/unreachable from outside, not only because of the local VPN/DNS configuration' ;;
    m125) I18N_TPL='Local settings may be irrelevant: the problem is on the network/ISP/domain side' ;;
    m126) I18N_TPL='check the domain from another device/network; manually: curl -H '\''accept: application/dns-json'\'' '\''https://cloudflare-dns.com/dns-query?name=<domain>&type=A'\''' ;;
    m127) I18N_TPL='External IP differs between Russian (%s) and global (%s) services: split routing / VPN is active' ;;
    m128) I18N_TPL='External IP via system proxy %s (%s) differs from direct (%s): browsers exit through a different address' ;;
    m129) I18N_TPL='Device IP addresses' ;;
    m130) I18N_TPL=' (default route)' ;;
    m131) I18N_TPL=' (tunnel)' ;;
    m132) I18N_TPL='Local' ;;
    m133) I18N_TPL='Local interface IPs: not detected' ;;
    m134) I18N_TPL='External IP: skipped (--no-external-dns or curl unavailable)' ;;
    m135) I18N_TPL='External (direct, RU & global): %s' ;;
    m136) I18N_TPL='External (direct, RU / global): %s / %s (differ — split routing)' ;;
    m137) I18N_TPL='External (direct, RU / global): %s / %s' ;;
    m138) I18N_TPL='External (direct): unavailable from both Russian and global services' ;;
    m139) I18N_TPL='External (via proxy %s): %s' ;;
    m140) I18N_TPL='External (via proxy %s, RU / global): %s / %s' ;;
    m141) I18N_TPL='Tunnels and proxies for %s' ;;
    m142) I18N_TPL='its DNS is asked first and does not know the domain' ;;
    m143) I18N_TPL='takes the traffic to the address' ;;
    m144) I18N_TPL='browsers send requests to it, it takes them past the VPN' ;;
    m145) I18N_TPL='keep' ;;
    m146) I18N_TPL='conflicts' ;;
    m147) I18N_TPL='does not affect this domain' ;;
    m148) I18N_TPL='Data collected for the diagnostic report' ;;
    m149) I18N_TPL='Network settings: DNS, system proxies, routing table, and PF firewall rules' ;;
    m150) I18N_TPL='Device IP addresses: local interface IPs (IPv4/IPv6, gateway, DHCP) and external public IPs via Russian and global services' ;;
    m151) I18N_TPL='VPN/proxy apps: running processes, launch services, and config folder names (file contents are not read)' ;;
    m152) I18N_TPL='Diagnostics: filtered DNS/NetworkExtension logs and a brief DNS packet capture' ;;
    m153) I18N_TPL='The report is saved only locally (%s) and is never uploaded automatically. Keep in mind it contains your IP addresses before sharing it.' ;;
    m154) I18N_TPL='Do you agree to collect these data and create the report?' ;;
    m155) I18N_TPL='Cancelled: no report file was created.' ;;
    m156) I18N_TPL='Invalid --domain: the name.zone format is required' ;;
    m157) I18N_TPL='DNS / VPN / Proxy diagnostics for macOS' ;;
    m158) I18N_TPL='User: %s' ;;
    m159) I18N_TPL='Host: %s   Script version: %s' ;;
    m160) I18N_TPL='>> DNS+VPN/Proxy full diagnostics (%s)' ;;
    m161) I18N_TPL='Domain to check' ;;
    m162) I18N_TPL='Latin or Cyrillic letters, in the name.zone format (for example example.com).' ;;
    m163) I18N_TPL='No terminal for entering the domain. Pass it with --domain=<host>.' ;;
    m164) I18N_TPL='No domain entered. Try again.' ;;
    m165) I18N_TPL='Invalid domain: the name.zone format is required (a single dot without labels is not allowed).' ;;
    m166) I18N_TPL='Non-ASCII (IDN) domain' ;;
    m167) I18N_TPL='Punycode for DNS queries: %s → %s' ;;
    m168) I18N_TPL='python3 is needed, but /usr/bin/python3 is unavailable without Command Line Tools.' ;;
    m169) I18N_TPL='Switching to installing Homebrew + python3.' ;;
    m170) I18N_TPL='python3 is needed for a non-ASCII domain, but it was not found.' ;;
    m171) I18N_TPL='Install Homebrew and python3?' ;;
    m172) I18N_TPL='A non-ASCII domain needs python3 (it converts the domain to punycode), and Homebrew is not installed on this Mac.\nThe installation is automatic and may take a few minutes.' ;;
    m173) I18N_TPL='Installing Homebrew...' ;;
    m174) I18N_TPL='Install python3 via Homebrew?' ;;
    m175) I18N_TPL='Needed to convert a non-ASCII domain to punycode.' ;;
    m176) I18N_TPL='Installing python3 via Homebrew' ;;
    m177) I18N_TPL='python3 installed' ;;
    m178) I18N_TPL='Could not install python3 via Homebrew' ;;
    m179) I18N_TPL='Could not convert the domain to punycode automatically.' ;;
    m180) I18N_TPL='Punycode domain for DNS queries' ;;
    m181) I18N_TPL='For example xn--... Press Enter to keep the original domain.' ;;
    m182) I18N_TPL='Using the manually specified query domain: %s' ;;
    m183) I18N_TPL='1/12 Collecting DNS settings (scutil)' ;;
    m184) I18N_TPL='Taking a single snapshot: scutil --dns' ;;
    m185) I18N_TPL='Reading system proxies: scutil --proxy' ;;
    m186) I18N_TPL='Recording basic resolver facts (nameserver_count)' ;;
    m187) I18N_TPL='>> scutil --dns (DNS settings)' ;;
    m188) I18N_TPL='\n>> scutil --proxy (proxy)' ;;
    m189) I18N_TPL='2/12 PF: status/anchors/rules' ;;
    m190) I18N_TPL='Reading pfctl: info / anchors / rules' ;;
    m191) I18N_TPL='Walking all anchors (including com.apple/*): looking for route-to/rdr/divert' ;;
    m192) I18N_TPL='Recording whether PF is enabled' ;;
    m193) I18N_TPL='\n>> PF: status, anchors, rules' ;;
    m194) I18N_TPL='\n>> PF_ANCHOR_RULES (nat/rdr + filter per anchor)' ;;
    m195) I18N_TPL='3/12 VPN/Proxy network extensions' ;;
    m196) I18N_TPL='Checking neagent (if available)' ;;
    m197) I18N_TPL='Reading systemextensionsctl list' ;;
    m198) I18N_TPL='\n>> VPN/Proxy network extensions' ;;
    m199) I18N_TPL='neagent not found, skipping' ;;
    m200) I18N_TPL='\n>> systemextensionsctl list' ;;
    m201) I18N_TPL='4/12 VPN/Proxy/PF processes' ;;
    m202) I18N_TPL='Looking for VPN/Proxy/Filter/DPI-bypass processes via pgrep' ;;
    m203) I18N_TPL='\n>> VPN/Proxy/PF PROCESSES' ;;
    m204) I18N_TPL='5/12 Launch services' ;;
    m205) I18N_TPL='Checking launchctl (user + system) and plist services of VPN/Proxy/DPI bypass' ;;
    m206) I18N_TPL='\n>> Launch services (launchd) VPN/Proxy' ;;
    m207) I18N_TPL='\n>> Launch services (launchd, system domain)' ;;
    m208) I18N_TPL='\n>> launch service plists' ;;
    m209) I18N_TPL='6/12 DNS traffic and PF blocks' ;;
    m210) I18N_TPL='Short DNS/mDNS/LLMNR capture: tcpdump' ;;
    m211) I18N_TPL='Looking for PF block events from the last hour' ;;
    m212) I18N_TPL='\n>> DNS traffic (30 packets)' ;;
    m213) I18N_TPL='\n>> PF blocks (1h)' ;;
    m214) I18N_TPL='No PF block events found in the last hour' ;;
    m215) I18N_TPL='7/12 App configs' ;;
    m216) I18N_TPL='Looking for VPN/proxy configs by folder names in ~/Library (file contents are not read).' ;;
    m217) I18N_TPL='If some folders are not accessible, the script will offer to grant access (macOS may also ask on its own); without it this step will be incomplete.' ;;
    m218) I18N_TPL='Scanning typical VPN/Proxy app config paths' ;;
    m219) I18N_TPL='Looking for DPI bypass tools (ZapretMac, zapret, SpoofDPI, ByeDPI)' ;;
    m220) I18N_TPL='\n>> App configs' ;;
    m221) I18N_TPL='8/12 Local port listeners' ;;
    m222) I18N_TPL='Checking who holds /dev/pf' ;;
    m223) I18N_TPL='Checking TCP LISTEN and UDP sockets on DNS/Proxy ports' ;;
    m224) I18N_TPL='\n>> /dev/pf users' ;;
    m225) I18N_TPL='\n>> Proxy/DNS TCP ports (LISTEN)' ;;
    m226) I18N_TPL='\n>> DNS UDP sockets' ;;
    m227) I18N_TPL='9/12 Network services and proxies' ;;
    m228) I18N_TPL='Walking network services' ;;
    m229) I18N_TPL='Reading DNS/proxy/PAC/bypass for each service' ;;
    m230) I18N_TPL='\n>> Network services' ;;
    m231) I18N_TPL='\n--- Service: %s ---' ;;
    m232) I18N_TPL='10/12 DNS resolver and network extension logs' ;;
    m233) I18N_TPL='Filtered mDNSResponder logs (query/fail/timeout)' ;;
    m234) I18N_TPL='Filtered NetworkExtension logs (dns/proxy/tunnel/fail)' ;;
    m235) I18N_TPL='\n>> mDNSResponder logs (3m)' ;;
    m236) I18N_TPL='\n>> Network extension logs (3m)' ;;
    m237) I18N_TPL='11/12 DNS availability check' ;;
    m238) I18N_TPL='Collecting DNS servers from scutil/networksetup/resolv.conf' ;;
    m239) I18N_TPL='Reading default route and utun inventory (RFC198.18 marker)' ;;
    m240) I18N_TPL='Reading the routing table: netstat -rn' ;;
    m241) I18N_TPL='Checking the domain via DNS servers and the system resolver (A)' ;;
    m242) I18N_TPL='\n>> DNS availability (%s)' ;;
    m243) I18N_TPL='none' ;;
    m244) I18N_TPL='DNS servers found: %s' ;;
    m245) I18N_TPL='\n>> Routing (netstat -rn)' ;;
    m246) I18N_TPL='note=utun in default seen only in the general/IPv6-heavy netstat view; this can be normal for macOS' ;;
    m247) I18N_TPL='\n>> INTERFACE_IP_ADDRESSES (active IPv4/IPv6)' ;;
    m248) I18N_TPL='Default interface %s has a link-local address (%s): DHCP did not assign an IP' ;;
    m249) I18N_TPL='\n>> UTUN interfaces (inventory)' ;;
    m250) I18N_TPL='Default route via %s with tunnel address %s (198.18/15)' ;;
    m251) I18N_TPL='\n>> Wi-Fi manual DNS/proxy' ;;
    m252) I18N_TPL='Wi-Fi DNS: not set manually (DHCP/Auto)' ;;
    m253) I18N_TPL='Wi-Fi DNS: set manually -> %s' ;;
    m254) I18N_TPL='unknown' ;;
    m255) I18N_TPL='Wi-Fi HTTP proxy: %s' ;;
    m256) I18N_TPL='Wi-Fi HTTPS proxy: %s' ;;
    m257) I18N_TPL='Wi-Fi PAC: %s' ;;
    m258) I18N_TPL='OK %s [A] status=%s answers=%s ips=%s' ;;
    m259) I18N_TPL='FAIL %s [A] reason=%s answers=%s' ;;
    m260) I18N_TPL='OK system resolver [A] status=%s answers=%s ips=%s' ;;
    m261) I18N_TPL='FAIL system resolver [A] reason=%s answers=%s' ;;
    m262) I18N_TPL='The system resolver does not resolve %s (A)' ;;
    m263) I18N_TPL='FAIL %s [A] reason=%s' ;;
    m264) I18N_TPL='OK %s [A]' ;;
    m265) I18N_TPL='FAIL system resolver [A]' ;;
    m266) I18N_TPL='The system resolver does not resolve %s (nslookup)' ;;
    m267) I18N_TPL='OK system resolver [A]' ;;
    m268) I18N_TPL='dig/nslookup not found, skipping the DNS check' ;;
    m269) I18N_TPL='12/12 Heuristics, scoped probe and final classification' ;;
    m270) I18N_TPL='Applying cause heuristics (proxy/pf/hosts/resolver/utun)' ;;
    m271) I18N_TPL='SCUTIL_SCOPED_NS_PROBE: checking the domain via scoped nameservers' ;;
    m272) I18N_TPL='Tunnel overlay: system proxy vs VPN routes, utun owners, browser path via the proxy' ;;
    m273) I18N_TPL='Building DNS_ONLY_RESULT, E2E_RESULT, PRIMARY_CLASSIFICATION and EVIDENCE_MATRIX' ;;
    m274) I18N_TPL='No DNS servers found in scutil --dns' ;;
    m275) I18N_TPL='PF is enabled and has block/drop rules: DNS filtering is possible' ;;
    m276) I18N_TPL='Local processes listen on port 53 and the system DNS points to them: %s' ;;
    m277) I18N_TPL='Port 53 is held by %sbut the system DNS does not point to it: this does not affect name resolution (typically port forwarding of lima/docker)' ;;
    m278) I18N_TPL='Custom resolver files exist in /etc/resolver' ;;
    m279) I18N_TPL='\n>> /etc/resolver (files)' ;;
    m280) I18N_TPL='A custom /etc/resolver scope applies to %s' ;;
    m281) I18N_TPL='Custom entries exist in /etc/hosts' ;;
    m282) I18N_TPL='Domain %s found in /etc/hosts' ;;
    m283) I18N_TPL='VPN/filtering network extensions are active: DNS filtering is possible' ;;
    m284) I18N_TPL='Active utun interfaces (UP+RUNNING+inet): %s' ;;
    m285) I18N_TPL='Default route via utun (IPv4 netstat -f inet): %s' ;;
    m286) I18N_TPL='Default route via utun (route get): %s' ;;
    m287) I18N_TPL='\n>> Possible causes of DNS problems' ;;
    m288) I18N_TPL='No obvious causes found by the heuristics' ;;
    m289) I18N_TPL='\n>> REPORT INCOMPLETE: check limitations' ;;
    m290) I18N_TPL='\n>> For your information (not problems)' ;;
    m291) I18N_TPL='Check result' ;;
    m292) I18N_TPL='Directly (ping, host, curl, apps without a proxy): the host opens' ;;
    m293) I18N_TPL='Directly (ping, host, curl, apps without a proxy): the host does not open' ;;
    m294) I18N_TPL='Through the system proxy %s (browsers): the host opens' ;;
    m295) I18N_TPL='Through the system proxy %s (browsers): the host does not open' ;;
    m296) I18N_TPL='No obvious DNS problems found by the heuristics.' ;;
    m297) I18N_TPL='Possible problems' ;;
    m298) I18N_TPL='For your information (not problems)' ;;
    m299) I18N_TPL='Report incomplete: some checks were not performed' ;;
    m300) I18N_TPL='Report' ;;
    m301) I18N_TPL='Saved to: %s%s%s' ;;
    m302) I18N_TPL='Disk access' ;;
    m303) I18N_TPL='Full Disk Access for %s was needed only while the script ran.' ;;
    m304) I18N_TPL='You can turn it off: System Settings > Privacy & Security > Full Disk Access > switch off %s.' ;;
    *) I18N_TPL="" ;;
  esac
}
# shellcheck disable=SC2088
i18n_ru() {
  case "$1" in
    m001) I18N_TPL='Неизвестный аргумент: %s (см. --help)' ;;
    m002) I18N_TPL='Проверка целостности не пройдена. Прерываю выполнение (--verify-integrity).' ;;
    m003) I18N_TPL='Проверка целостности пройдена (checksums.txt).' ;;
    m004) I18N_TPL='Не найден scripts/integrity-lib.sh рядом со скриптом — --verify-integrity недоступен в этом режиме запуска (например, при curl | bash).' ;;
    m005) I18N_TPL='Требуются права администратора' ;;
    m006) I18N_TPL='Сейчас потребуется ввести локальный пароль от вашей учётной записи macOS (тот, которым вы входите в систему).' ;;
    m007) I18N_TPL='Символы при вводе не отображаются, это нормально. После ввода нажмите Enter.' ;;
    m008) I18N_TPL='Пароль учётной записи Mac: ' ;;
    m009) I18N_TPL='Не удалось получить sudo-сессию заранее. Возможны дополнительные запросы пароля в ходе диагностики.' ;;
    m010) I18N_TPL='да (авто, --yes)' ;;
    m011) I18N_TPL='Введите д или н.' ;;
    m012) I18N_TPL='DNS сервер %s не резолвит %s (A): %s' ;;
    m013) I18N_TPL='%s резолвится только через VPN (utun); остальные DNS его не знают — ожидаемо для split-DNS: %s' ;;
    m014) I18N_TPL='DNS серверы не знают %s (NXDOMAIN/NODATA), но системный резолвер его резолвит — ожидаемо для split-DNS: %s' ;;
    m015) I18N_TPL='родитель' ;;
    m016) I18N_TPL='отключить в его профиле приём DNS-серверов от VPN (OpenVPN: pull-filter ignore "dhcp-option DNS") или попросить админа выдавать DNS только для своих доменов' ;;
    m017) I18N_TPL='убрать строку DNS = из секции [Interface] туннеля' ;;
    m018) I18N_TPL='tailscale set --accept-dns=false' ;;
    m019) I18N_TPL='выключить в клиенте перехват DNS / fake-ip или добавить для домена правило DNS direct' ;;
    m020) I18N_TPL='добавить в маршрутизации клиента правило direct для домена и частных сетей (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)' ;;
    m021) I18N_TPL='исключить эту сеть из туннеля (split tunneling) или не заворачивать в него весь трафик' ;;
    m022) I18N_TPL='настроить в нём split tunneling / split DNS только для его сетей' ;;
    m023) I18N_TPL=' (резолвер приписан туннелю косвенно: это единственный VPN-туннель без собственного DNS)' ;;
    m024) I18N_TPL='системный прокси' ;;
    m025) I18N_TPL='нужного туннеля' ;;
    m026) I18N_TPL='нужный туннель' ;;
    m027) I18N_TPL='Наложение туннелей (DNS): системный резолвер сначала спрашивает %s туннеля %s%s (order %s), а тот не знает %s. DNS %s домен знает, но до него запрос не доходит. Оставить: %s. %s: отключить на время работы с %s, либо %s.' ;;
    m028) I18N_TPL='неизвестно (lsof не показал сокеты utun_control)' ;;
    m029) I18N_TPL='удалённый прокси' ;;
    m030) I18N_TPL='неизвестно (слушатель порта не найден)' ;;
    m031) I18N_TPL='Наложение туннелей: %s резолвит DNS туннеля %s%s, а трафик к %s уходит в другой туннель %s%s. Отключите один из клиентов или исключите эту сеть из второго туннеля (split tunneling).' ;;
    m032) I18N_TPL='%s резолвит DNS VPN (%s), но маршрута в VPN до %s нет: трафик уходит через %s мимо туннеля' ;;
    m033) I18N_TPL='сервис' ;;
    m034) I18N_TPL='Включена автонастройка прокси (PAC): %s. Путь браузера зависит от PAC-скрипта, скрипт его не вычисляет — проверьте вручную, что %s в нём идёт DIRECT.' ;;
    m035) I18N_TPL='Включён системный прокси %s (%s), но %s в его исключениях — браузеры идут напрямую' ;;
    m036) I18N_TPL='Браузеры ходят на %s через системный прокси %s (%s) — этот путь работает' ;;
    m037) I18N_TPL='Наложение туннелей: %s (%s) доступен только через туннель %s%s, но браузеры отправляют запросы в системный прокси %s (%s), и он уводит их мимо этого туннеля. Напрямую (ping/host/curl) хост открывается, через прокси — нет (%s). Решение: в клиенте прокси добавить правило direct для домена %s (правило по домену, а не только по IP), либо внести его в исключения прокси: %s (клиент может перезаписать это при переподключении), либо выключить системный прокси этого клиента на время работы с VPN.' ;;
    m038) I18N_TPL='Системный прокси %s (%s) не пропускает https://%s (%s), а напрямую хост работает — браузеры его не откроют. Добавьте домен в исключения прокси или правило direct в клиенте: %s' ;;
    m039) I18N_TPL='Системный прокси включен: %s (%s); через прокси: %s' ;;
    m040) I18N_TPL='ТЕСТ ЧАСТИЧНО ПРОЙДЕН: напрямую (ping/host/curl) хост доступен, но не через системный прокси %s, которым пользуются браузеры' ;;
    m041) I18N_TPL='DNS-инструменты дали NXDOMAIN, но e2e resolve успешен: возможен mismatch IDN/резолвера (query=%s)' ;;
    m042) I18N_TPL='ТЕСТ УСПЕШНО ПРОЙДЕН: хост доступен, TLS и HTTP в норме' ;;
    m043) I18N_TPL='ТЕСТ ЧАСТИЧНО ПРОЙДЕН: хост доступен, но TLS сертификат не прошел проверку доверия' ;;
    m044) I18N_TPL='ТЕСТ НЕ ПРОЙДЕН: есть проблемы с доступностью, резолвингом или TLS' ;;
    m045) I18N_TPL='SpoofDPI (локальный HTTP-прокси)' ;;
    m046) I18N_TPL='brew services stop spoofdpi (и выключить системный прокси на 127.0.0.1)' ;;
    m047) I18N_TPL='ByeDPI (ciadpi, локальный SOCKS-прокси)' ;;
    m048) I18N_TPL='остановить ciadpi/ByeDPI и убрать SOCKS-прокси из настроек сети' ;;
    m049) I18N_TPL='Если ранее вы отказали в запросе — macOS повторно не спросит. Если запроса не было — папка защищена системой. В обоих случаях: Системные настройки → Конфиденциальность и безопасность → «Полный доступ к диску» → включить %s и перезапустить скрипт (сброс прошлых решений: tccutil reset All%s)' ;;
    m050) I18N_TPL='denied: ... и ещё %s' ;;
    m051) I18N_TPL='%s; ... (всего %s)' ;;
    m052) I18N_TPL='Шаг 7/12 (конфиги приложений): macOS не дала доступ к папкам — %s. Поиск конфигов VPN/прокси в них не выполнен. %s' ;;
    m053) I18N_TPL='Поиск конфигов неполный, это отмечено в отчёте.' ;;
    m054) I18N_TPL='macOS не дала доступ к папкам (%s шт.):' ;;
    m055) I18N_TPL='  ... и ещё %s (см. отчёт)' ;;
    m056) I18N_TPL='Для этих папок macOS не показывает запрос — доступ выдаётся вручную: «Полный доступ к диску» для %s.' ;;
    m057) I18N_TPL='Открыть Системные настройки и выдать доступ сейчас?' ;;
    m058) I18N_TPL='1. В открывшемся окне включите %s (если его нет в списке: «+» → Программы → Утилиты → %s).' ;;
    m059) I18N_TPL='2. Если macOS предложит завершить %s — выберите «Позже», иначе диагностика прервётся.' ;;
    m060) I18N_TPL='3. Вернитесь сюда и нажмите Enter.' ;;
    m061) I18N_TPL='Нажмите Enter, когда доступ выдан (или чтобы продолжить без него)... ' ;;
    m062) I18N_TPL='Доступ получен, поиск конфигов выполнен полностью.' ;;
    m063) I18N_TPL='Доступ пока не действует. Права применятся после перезапуска %s — перезапустите его и запустите скрипт снова.' ;;
    m064) I18N_TPL='Отчёт выделен в Finder — его можно перетащить в мессенджер или письмо.' ;;
    m065) I18N_TPL=', PF: %s %s в анкере %s' ;;
    m066) I18N_TPL='Активен DPI-обход %s (признаки: %s%s): перехватывает исходящий трафик и может отправлять его мимо VPN-туннеля. Остановить: %s' ;;
    m067) I18N_TPL='Установлен DPI-обход %s (признаки: %s), сейчас не активен. Если проблемы появляются после его запуска — остановить: %s' ;;
    m068) I18N_TPL='%s %s в анкере %s' ;;
    m069) I18N_TPL='PF перенаправляет исходящий трафик (%s): пакеты могут уходить мимо VPN/таблицы маршрутизации' ;;
    m070) I18N_TPL='Независимые внешние резолверы не знают %s, а системный резолвер отдаёт только приватные адреса (%s) — это внутренний домен, отказ снаружи ожидаем' ;;
    m071) I18N_TPL='tcpdump: нет DNS/mDNS/LLMNR трафика (или лимит времени %sс)' ;;
    m072) I18N_TPL='nameserver в scutil не найден' ;;
    m073) I18N_TPL='системный резолвер не отвечает' ;;
    m074) I18N_TPL='все DNS сервера не отвечают' ;;
    m075) I18N_TPL='для домена действует /etc/resolver scope' ;;
    m076) I18N_TPL='домен присутствует в /etc/hosts' ;;
    m077) I18N_TPL='контрдоказательство: системный резолвер успешен' ;;
    m078) I18N_TPL='default route через utun' ;;
    m079) I18N_TPL='обнаружены utun с адресом из 198.18/15' ;;
    m080) I18N_TPL='есть активные utun интерфейсы' ;;
    m081) I18N_TPL='DNS серверы отвечают напрямую, но системный резолвер падает' ;;
    m082) I18N_TPL='локальный процесс слушает DNS порт 53' ;;
    m083) I18N_TPL='системный прокси включен' ;;
    m084) I18N_TPL='активны network extension VPN/фильтрации' ;;
    m085) I18N_TPL='совпадение локального перехватчика и отказа резолвера' ;;
    m086) I18N_TPL='PF включен' ;;
    m087) I18N_TPL='есть PF block/drop правила' ;;
    m088) I18N_TPL='есть PF block события за последний час' ;;
    m089) I18N_TPL='резолвер(ы) возвращают приватный/зарезервированный IP вместо публичного консенсуса (%s шт.)' ;;
    m090) I18N_TPL='часть резолверов отвечает IP, отличным от большинства (%s шт.)' ;;
    m091) I18N_TPL='рассинхронизация ответов ограничена VPN/utun путями' ;;
    m092) I18N_TPL='рассинхронизация ответов вне VPN — вероятно локальная сеть/провайдер, не VPN' ;;
    m093) I18N_TPL='независимые внешние резолверы (не из конфигурации системы) тоже не резолвят домен' ;;
    m094) I18N_TPL='DNS по UDP:53 к внешним резолверам не проходит, но DoH (443) работает — похоже на избирательную блокировку DNS-порта' ;;
    m095) I18N_TPL='независимые резолверы отвечают нормально, а системный резолвер — нет: проблема локальная' ;;
    m096) I18N_TPL='неизвестный' ;;
    m097) I18N_TPL='активен DPI-обход: %s' ;;
    m098) I18N_TPL='в анкере' ;;
    m099) I18N_TPL='PF перенаправляет исходящий трафик: %s' ;;
    m100) I18N_TPL='DNS резолвит домен, но TCP-соединение не устанавливается' ;;
    m101) I18N_TPL='целевой адрес приватный (%s) — ресурс за VPN, а перехваченный трафик уходит через шлюз физического интерфейса' ;;
    m102) I18N_TPL='системный прокси %s (%s) забирает трафик браузеров, а целевой адрес маршрутизируется в туннель %s' ;;
    m103) I18N_TPL='напрямую хост открывается, через системный прокси — нет (%s)' ;;
    m104) I18N_TPL='имя резолвит DNS туннеля %s, а трафик к адресу уходит через %s' ;;
    m105) I18N_TPL='DNS другого туннеля (%s) стоит первым в порядке резолверов и не знает домен, а DNS нужного туннеля знает' ;;
    m106) I18N_TPL='одинаковые маршруты на нескольких интерфейсах, включая utun' ;;
    m107) I18N_TPL='одновременно активны туннели/прокси: %s шт.' ;;
    m108) I18N_TPL='Проблема на уровне DNS конфигурации/резолвера' ;;
    m109) I18N_TPL='Имя может не резолвиться даже без явных сетевых блоков' ;;
    m110) I18N_TPL='Проблема маршрутизации DNS через VPN/utun' ;;
    m111) I18N_TPL='DNS запросы могут уходить через неожиданный интерфейс' ;;
    m112) I18N_TPL='Локальный перехват/модификация DNS трафика' ;;
    m113) I18N_TPL='Локальный агент может подменять DNS/прокси поведение' ;;
    m114) I18N_TPL='Политики фильтрации (PF/Firewall) влияют на DNS' ;;
    m115) I18N_TPL='DNS запросы могут блокироваться правилами ОС' ;;
    m116) I18N_TPL='sudo pfctl -a '\''<анкер>'\'' -sr и остановить ПО, загрузившее анкер' ;;
    m117) I18N_TPL='DPI-обход (zapret и аналоги) перехватывает трафик и отправляет его мимо VPN/таблицы маршрутизации' ;;
    m118) I18N_TPL='TCP 80/443 к ресурсам за VPN (и часть внешних) зависает до таймаута, хотя DNS в порядке' ;;
    m119) I18N_TPL='%s; затем повторить тест' ;;
    m120) I18N_TPL='оставить подключённым один клиент' ;;
    m121) I18N_TPL='Наложение туннелей: два VPN/прокси-клиента делят один и тот же трафик' ;;
    m122) I18N_TPL='ping/host работают, а в браузере сайт не открывается (или наоборот)' ;;
    m123) I18N_TPL='оставить: %s; исправить: %s' ;;
    m124) I18N_TPL='Проблема вне этой машины: домен фильтруется/недоступен снаружи, а не только из-за локальной VPN/DNS конфигурации' ;;
    m125) I18N_TPL='Локальные настройки могут быть ни при чём — проблема на стороне сети/провайдера/самого домена' ;;
    m126) I18N_TPL='проверить домен с другого устройства/сети; вручную curl -H '\''accept: application/dns-json'\'' '\''https://cloudflare-dns.com/dns-query?name=<domain>&type=A'\''' ;;
    m127) I18N_TPL='Внешний IP различается для российских (%s) и глобальных (%s) сервисов: работает split-маршрутизация / VPN' ;;
    m128) I18N_TPL='Внешний IP через системный прокси %s (%s) отличается от прямого (%s): браузеры выходят с другого адреса' ;;
    m129) I18N_TPL='IP-адреса устройства' ;;
    m130) I18N_TPL=' (маршрут по умолчанию)' ;;
    m131) I18N_TPL=' (туннель)' ;;
    m132) I18N_TPL='Локальный' ;;
    m133) I18N_TPL='Локальные IP интерфейсов: не определены' ;;
    m134) I18N_TPL='Внешний IP: пропущено (--no-external-dns или нет curl)' ;;
    m135) I18N_TPL='Внешний (напрямую, РФ и глобальный): %s' ;;
    m136) I18N_TPL='Внешний (напрямую, РФ / глобальный): %s / %s (различаются — split-маршрутизация)' ;;
    m137) I18N_TPL='Внешний (напрямую, РФ / глобальный): %s / %s' ;;
    m138) I18N_TPL='Внешний (напрямую): не удалось определить ни через российские, ни через глобальные сервисы' ;;
    m139) I18N_TPL='Внешний (через прокси %s): %s' ;;
    m140) I18N_TPL='Внешний (через прокси %s, РФ / глобальный): %s / %s' ;;
    m141) I18N_TPL='Туннели и прокси для %s' ;;
    m142) I18N_TPL='его DNS спрашивается первым и не знает домен' ;;
    m143) I18N_TPL='забирает трафик к адресу' ;;
    m144) I18N_TPL='браузеры отправляют запросы в него, он уводит их мимо VPN' ;;
    m145) I18N_TPL='оставить' ;;
    m146) I18N_TPL='мешает' ;;
    m147) I18N_TPL='не влияет на этот домен' ;;
    m148) I18N_TPL='Какие данные будут собраны в отчёт' ;;
    m149) I18N_TPL='Сетевые настройки: DNS, системные прокси, таблица маршрутов и правила PF' ;;
    m150) I18N_TPL='IP-адреса устройства: локальные адреса интерфейсов (IPv4/IPv6, шлюз, DHCP) и внешние публичные IP через российские и глобальные сервисы' ;;
    m151) I18N_TPL='VPN/прокси-приложения: запущенные процессы, службы и имена папок конфигов (содержимое файлов не читается)' ;;
    m152) I18N_TPL='Диагностика: фильтрованные логи DNS/NetworkExtension и краткий захват DNS-пакетов' ;;
    m153) I18N_TPL='Отчёт сохраняется только локально (%s) и никуда не отправляется автоматически. Учитывайте, что он содержит ваши IP-адреса, прежде чем пересылать его.' ;;
    m154) I18N_TPL='Вы согласны на сбор этих данных и создание отчёта?' ;;
    m155) I18N_TPL='Отменено: файл отчёта не создан.' ;;
    m156) I18N_TPL='Некорректный --domain: требуется формат вида name.zone' ;;
    m157) I18N_TPL='Диагностика DNS / VPN / Прокси на macOS' ;;
    m158) I18N_TPL='Пользователь: %s' ;;
    m159) I18N_TPL='Хост: %s   Версия скрипта: %s' ;;
    m160) I18N_TPL='>> DNS+VPN/Прокси Диагностика Полная (%s)' ;;
    m161) I18N_TPL='Домен для проверки DNS' ;;
    m162) I18N_TPL='Латиницей или кириллицей, в формате name.zone (например example.com).' ;;
    m163) I18N_TPL='Нет терминала для ввода домена. Укажите его флагом --domain=<host>.' ;;
    m164) I18N_TPL='Домен не введён. Повторите ввод.' ;;
    m165) I18N_TPL='Некорректный домен: требуется формат вида name.zone (одна точка без меток недопустима).' ;;
    m166) I18N_TPL='Кириллический домен' ;;
    m167) I18N_TPL='Punycode для DNS-запросов: %s → %s' ;;
    m168) I18N_TPL='Нужен python3, но /usr/bin/python3 недоступен без Command Line Tools.' ;;
    m169) I18N_TPL='Переходим на установку Homebrew + python3.' ;;
    m170) I18N_TPL='Нужен python3 для кириллического домена, но он не найден.' ;;
    m171) I18N_TPL='Установить Homebrew и python3?' ;;
    m172) I18N_TPL='Для кириллического домена нужен python3 (он переводит домен в punycode), а Homebrew на этом Mac не найден.\nУстановка идёт автоматически и может занять несколько минут.' ;;
    m173) I18N_TPL='Устанавливаем Homebrew...' ;;
    m174) I18N_TPL='Установить python3 через Homebrew?' ;;
    m175) I18N_TPL='Нужен для перевода кириллического домена в punycode.' ;;
    m176) I18N_TPL='Устанавливаем python3 через Homebrew' ;;
    m177) I18N_TPL='python3 установлен' ;;
    m178) I18N_TPL='Не удалось установить python3 через Homebrew' ;;
    m179) I18N_TPL='Автоматически перевести домен в punycode не удалось.' ;;
    m180) I18N_TPL='Punycode-домен для DNS-запросов' ;;
    m181) I18N_TPL='Например xn--... Enter — оставить исходный домен.' ;;
    m182) I18N_TPL='Используем заданный вручную домен для запросов: %s' ;;
    m183) I18N_TPL='1/12 Сбор DNS настроек (scutil)' ;;
    m184) I18N_TPL='Снимаем единый snapshot: scutil --dns' ;;
    m185) I18N_TPL='Снимаем системные прокси: scutil --proxy' ;;
    m186) I18N_TPL='Фиксируем базовые факты resolver (nameserver_count)' ;;
    m187) I18N_TPL='>> scutil --dns (DNS настройки)' ;;
    m188) I18N_TPL='\n>> scutil --proxy (прокси)' ;;
    m189) I18N_TPL='2/12 PF: статус/анкоры/правила' ;;
    m190) I18N_TPL='Читаем pfctl: info / anchors / rules' ;;
    m191) I18N_TPL='Обходим все анкеры (включая com.apple/*): ищем route-to/rdr/divert' ;;
    m192) I18N_TPL='Фиксируем факт: PF включен или нет' ;;
    m193) I18N_TPL='\n>> PF: статус, анкоры, правила' ;;
    m194) I18N_TPL='\n>> PF_ANCHOR_RULES (nat/rdr + filter по каждому анкеру)' ;;
    m195) I18N_TPL='3/12 Сетевые расширения VPN/Прокси' ;;
    m196) I18N_TPL='Проверяем neagent (если доступен)' ;;
    m197) I18N_TPL='Снимаем systemextensionsctl list' ;;
    m198) I18N_TPL='\n>> Сетевые расширения VPN/Прокси' ;;
    m199) I18N_TPL='neagent не найден, пропуск' ;;
    m200) I18N_TPL='\n>> systemextensionsctl список' ;;
    m201) I18N_TPL='4/12 Процессы VPN/Прокси/PF' ;;
    m202) I18N_TPL='Ищем процессы VPN/Proxy/Filter/DPI-обхода через pgrep' ;;
    m203) I18N_TPL='\n>> ПРОЦЕССЫ VPN/Прокси/PF' ;;
    m204) I18N_TPL='5/12 Службы запуска' ;;
    m205) I18N_TPL='Проверяем launchctl (user + system) и plist сервисы VPN/Proxy/DPI-обхода' ;;
    m206) I18N_TPL='\n>> Службы запуска (launchd) VPN/Прокси' ;;
    m207) I18N_TPL='\n>> Службы запуска (launchd, system-домен)' ;;
    m208) I18N_TPL='\n>> plist служб запуска' ;;
    m209) I18N_TPL='6/12 DNS трафик и PF блоки' ;;
    m210) I18N_TPL='Короткий capture DNS/mDNS/LLMNR: tcpdump' ;;
    m211) I18N_TPL='Ищем PF block события за 1 час' ;;
    m212) I18N_TPL='\n>> DNS трафик (30 пакетов)' ;;
    m213) I18N_TPL='\n>> PF блоки (1ч)' ;;
    m214) I18N_TPL='PF block-события за 1ч не обнаружены' ;;
    m215) I18N_TPL='7/12 Конфиги приложений' ;;
    m216) I18N_TPL='Ищем конфиги VPN/прокси по именам папок в ~/Library (содержимое не читается).' ;;
    m217) I18N_TPL='Если доступа к части папок нет, скрипт предложит выдать его (macOS может спросить и сама) — без него шаг будет неполным.' ;;
    m218) I18N_TPL='Сканируем типовые пути конфигов VPN/Proxy приложений' ;;
    m219) I18N_TPL='Ищем DPI-обходы (ZapretMac, zapret, SpoofDPI, ByeDPI)' ;;
    m220) I18N_TPL='\n>> Конфиги приложений' ;;
    m221) I18N_TPL='8/12 Локальные слушатели портов' ;;
    m222) I18N_TPL='Проверяем, кто держит /dev/pf' ;;
    m223) I18N_TPL='Проверяем TCP LISTEN и UDP сокеты DNS/Proxy портов' ;;
    m224) I18N_TPL='\n>> /dev/pf пользователи' ;;
    m225) I18N_TPL='\n>> Прокси/DNS TCP порты (LISTEN)' ;;
    m226) I18N_TPL='\n>> DNS UDP сокеты' ;;
    m227) I18N_TPL='9/12 Сетевые сервисы и прокси' ;;
    m228) I18N_TPL='Обходим network services' ;;
    m229) I18N_TPL='Снимаем DNS/proxy/PAC/bypass для каждого сервиса' ;;
    m230) I18N_TPL='\n>> Сетевые сервисы' ;;
    m231) I18N_TPL='\n--- Сервис: %s ---' ;;
    m232) I18N_TPL='10/12 Логи DNS резолвера и сетевых расширений' ;;
    m233) I18N_TPL='Фильтрованные логи mDNSResponder (query/fail/timeout)' ;;
    m234) I18N_TPL='Фильтрованные логи NetworkExtension (dns/proxy/tunnel/fail)' ;;
    m235) I18N_TPL='\n>> mDNSResponder логи (3м)' ;;
    m236) I18N_TPL='\n>> Логи сетевых расширений (3м)' ;;
    m237) I18N_TPL='11/12 Проверка доступности DNS' ;;
    m238) I18N_TPL='Собираем DNS servers из scutil/networksetup/resolv.conf' ;;
    m239) I18N_TPL='Снимаем default route и utun inventory (RFC198.18 маркер)' ;;
    m240) I18N_TPL='Снимаем таблицу маршрутизации: netstat -rn' ;;
    m241) I18N_TPL='Проверяем домен через DNS servers и системный resolver (A)' ;;
    m242) I18N_TPL='\n>> DNS доступность (%s)' ;;
    m243) I18N_TPL='нет' ;;
    m244) I18N_TPL='DNS сервера обнаружены: %s' ;;
    m245) I18N_TPL='\n>> Маршрутизация (netstat -rn)' ;;
    m246) I18N_TPL='note=utun в default замечены только в общем/часто IPv6 представлении netstat; это может быть штатно для macOS' ;;
    m247) I18N_TPL='\n>> INTERFACE_IP_ADDRESSES (активные IPv4/IPv6)' ;;
    m248) I18N_TPL='На основном интерфейсе %s link-local адрес (%s): DHCP не выдал IP-адрес' ;;
    m249) I18N_TPL='\n>> UTUN интерфейсы (inventory)' ;;
    m250) I18N_TPL='Default route через %s с tunnel-адресом %s (198.18/15)' ;;
    m251) I18N_TPL='\n>> Wi-Fi ручной DNS/прокси' ;;
    m252) I18N_TPL='Wi-Fi DNS: не задан вручную (DHCP/Авто)' ;;
    m253) I18N_TPL='Wi-Fi DNS: вручную задан -> %s' ;;
    m254) I18N_TPL='неизвестно' ;;
    m255) I18N_TPL='Wi-Fi HTTP прокси: %s' ;;
    m256) I18N_TPL='Wi-Fi HTTPS прокси: %s' ;;
    m257) I18N_TPL='Wi-Fi PAC: %s' ;;
    m258) I18N_TPL='УСПЕХ %s [A] status=%s answers=%s ips=%s' ;;
    m259) I18N_TPL='СБОЙ %s [A] reason=%s answers=%s' ;;
    m260) I18N_TPL='УСПЕХ системный резолвер [A] status=%s answers=%s ips=%s' ;;
    m261) I18N_TPL='СБОЙ системный резолвер [A] reason=%s answers=%s' ;;
    m262) I18N_TPL='Системный резолвер не резолвит %s (A)' ;;
    m263) I18N_TPL='СБОЙ %s [A] reason=%s' ;;
    m264) I18N_TPL='УСПЕХ %s [A]' ;;
    m265) I18N_TPL='СБОЙ системный резолвер [A]' ;;
    m266) I18N_TPL='Системный резолвер не резолвит %s (nslookup)' ;;
    m267) I18N_TPL='УСПЕХ системный резолвер [A]' ;;
    m268) I18N_TPL='dig/nslookup не найден, пропуск проверки DNS' ;;
    m269) I18N_TPL='12/12 Эвристика, scoped probe и итоговая классификация' ;;
    m270) I18N_TPL='Применяем эвристики causes (proxy/pf/hosts/resolver/utun)' ;;
    m271) I18N_TPL='SCUTIL_SCOPED_NS_PROBE: проверка домена по scoped nameserver' ;;
    m272) I18N_TPL='Наложение туннелей: системный прокси vs VPN-маршруты, владельцы utun, путь браузера через прокси' ;;
    m273) I18N_TPL='Формируем DNS_ONLY_RESULT, E2E_RESULT, PRIMARY_CLASSIFICATION и EVIDENCE_MATRIX' ;;
    m274) I18N_TPL='DNS серверы не обнаружены в scutil --dns' ;;
    m275) I18N_TPL='PF включен и есть block/drop правила: возможна фильтрация DNS' ;;
    m276) I18N_TPL='Локальные процессы слушают 53 порт, и системный DNS указывает на них: %s' ;;
    m277) I18N_TPL='Порт 53 занят: %s— но системный DNS на него не указывает, на резолвинг это не влияет (обычно проброс порта lima/docker)' ;;
    m278) I18N_TPL='Есть кастомные resolver-файлы в /etc/resolver' ;;
    m279) I18N_TPL='\n>> /etc/resolver (файлы)' ;;
    m280) I18N_TPL='Для %s действует кастомный /etc/resolver scope' ;;
    m281) I18N_TPL='Есть кастомные записи в /etc/hosts' ;;
    m282) I18N_TPL='Домен %s найден в /etc/hosts' ;;
    m283) I18N_TPL='Активны сетевые расширения VPN/фильтрации: возможна фильтрация DNS' ;;
    m284) I18N_TPL='Активные utun-интерфейсы (UP+RUNNING+inet): %s' ;;
    m285) I18N_TPL='Маршрут по умолчанию через utun (IPv4 netstat -f inet): %s' ;;
    m286) I18N_TPL='Маршрут по умолчанию через utun (route get): %s' ;;
    m287) I18N_TPL='\n>> Возможные причины проблем с DNS' ;;
    m288) I18N_TPL='Не найдено явных причин по эвристикам' ;;
    m289) I18N_TPL='\n>> ОТЧЁТ НЕПОЛНЫЙ: ограничения проверки' ;;
    m290) I18N_TPL='\n>> К сведению (не проблемы)' ;;
    m291) I18N_TPL='Результат проверки' ;;
    m292) I18N_TPL='Напрямую (ping, host, curl, приложения без прокси): хост открывается' ;;
    m293) I18N_TPL='Напрямую (ping, host, curl, приложения без прокси): хост не открывается' ;;
    m294) I18N_TPL='Через системный прокси %s (браузеры): хост открывается' ;;
    m295) I18N_TPL='Через системный прокси %s (браузеры): хост не открывается' ;;
    m296) I18N_TPL='Не найдено явных проблем с DNS по эвристике.' ;;
    m297) I18N_TPL='Возможные проблемы' ;;
    m298) I18N_TPL='К сведению (не проблемы)' ;;
    m299) I18N_TPL='Отчёт неполный: часть проверок не выполнена' ;;
    m300) I18N_TPL='Отчёт' ;;
    m301) I18N_TPL='Сохранён в: %s%s%s' ;;
    m302) I18N_TPL='Доступ к диску' ;;
    m303) I18N_TPL='«Полный доступ к диску» для %s был нужен только на время работы скрипта.' ;;
    m304) I18N_TPL='Его можно отключить: Системные настройки → Конфиденциальность и безопасность → Полный доступ к диску → выключите переключатель рядом с %s.' ;;
    *) I18N_TPL="" ;;
  esac
}
# shellcheck disable=SC2088
i18n_zh() {
  case "$1" in
    m001) I18N_TPL='未知参数：%s（请查看 --help）' ;;
    m002) I18N_TPL='完整性校验失败，中止执行（--verify-integrity）。' ;;
    m003) I18N_TPL='完整性校验通过（checksums.txt）。' ;;
    m004) I18N_TPL='脚本同级目录未找到 scripts/integrity-lib.sh：当前运行模式不支持 --verify-integrity（例如通过 curl | bash 运行）。' ;;
    m005) I18N_TPL='需要管理员权限' ;;
    m006) I18N_TPL='接下来将要求输入您 macOS 账户的本地登录密码。' ;;
    m007) I18N_TPL='输入密码时不会显示字符，这属于正常现象。输入完成后请按 Enter 键。' ;;
    m008) I18N_TPL='Mac 账户密码：' ;;
    m009) I18N_TPL='无法提前获取 sudo 会话。诊断过程中可能会再次要求输入密码。' ;;
    m010) I18N_TPL='是（自动，--yes）' ;;
    m011) I18N_TPL='请输入 y 或 n。' ;;
    m012) I18N_TPL='DNS 服务器 %s 无法解析 %s (A)：%s' ;;
    m013) I18N_TPL='%s 仅通过 VPN (utun) 解析；其他 DNS 服务器不认识该域名：符合 split-DNS 预期：%s' ;;
    m014) I18N_TPL='DNS 服务器不认识 %s (NXDOMAIN/NODATA)，但系统解析器可以解析：符合 split-DNS 预期：%s' ;;
    m015) I18N_TPL='父进程' ;;
    m016) I18N_TPL='在其配置文件中禁用从该 VPN 获取 DNS 服务器（OpenVPN：pull-filter ignore "dhcp-option DNS"），或请管理员仅为其自有域名推送 DNS' ;;
    m017) I18N_TPL='删除该隧道 [Interface] 区块中的 DNS = 行' ;;
    m018) I18N_TPL='tailscale set --accept-dns=false' ;;
    m019) I18N_TPL='在客户端中关闭 DNS 拦截 / fake-ip，或为该域名添加 DNS 直连（direct）规则' ;;
    m020) I18N_TPL='在客户端路由中为该域名和私有网段（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16）添加直连（direct）规则' ;;
    m021) I18N_TPL='将该网段从隧道中排除（split tunneling），或停止将全部流量都走该隧道' ;;
    m022) I18N_TPL='在其中配置 split tunneling / split-DNS，仅代理其自有网段' ;;
    m023) I18N_TPL=' （该解析器被间接归属到此隧道：它是唯一没有独立 DNS 的 VPN 隧道）' ;;
    m024) I18N_TPL='系统代理' ;;
    m025) I18N_TPL='所需隧道' ;;
    m026) I18N_TPL='所需隧道' ;;
    m027) I18N_TPL='隧道叠加 (DNS)：系统解析器首先询问 %s（属于 %s%s，order %s），但它不认识 %s。%s 的 DNS 认识该域名，但请求未能到达。建议保留：%s。%s：访问 %s 时请先断开它，或 %s。' ;;
    m028) I18N_TPL='未知（lsof 未返回 utun_control 套接字）' ;;
    m029) I18N_TPL='远程代理' ;;
    m030) I18N_TPL='未知（未找到监听该端口的进程）' ;;
    m031) I18N_TPL='隧道叠加：%s 由隧道 %s%s 的 DNS 解析，但发往 %s 的流量进入了另一个隧道 %s%s。请断开其中一个客户端，或将该网段从第二个隧道中排除（split tunneling）。' ;;
    m032) I18N_TPL='%s 由 VPN DNS (%s) 解析，但没有通往 %s 的 VPN 路由：流量经由 %s 绕过了隧道' ;;
    m033) I18N_TPL='服务' ;;
    m034) I18N_TPL='已启用代理自动配置 (PAC)：%s。浏览器路径取决于 PAC 脚本，本脚本不会解析执行它。请手动检查 %s 在其中是否走 DIRECT。' ;;
    m035) I18N_TPL='系统代理 %s (%s) 已启用，但 %s 在其例外列表中：浏览器直连访问' ;;
    m036) I18N_TPL='浏览器通过系统代理 %s (%s) 访问 %s：此路径正常' ;;
    m037) I18N_TPL='隧道叠加：%s (%s) 仅可通过隧道 %s%s 访问，但浏览器将请求发送到系统代理 %s (%s)，导致流量绕过该隧道。直连（ping/host/curl）可访问，通过代理则无法访问 (%s)。解决方法：在代理客户端中为域名 %s 添加直连（direct）规则（按域名匹配，而非仅按 IP），或将其加入代理例外列表：%s（客户端重连时可能会覆盖此设置），或者在使用 VPN 期间关闭该客户端的系统代理。' ;;
    m038) I18N_TPL='系统代理 %s (%s) 无法通过 https://%s (%s)，但直连可正常访问：浏览器将无法打开该站点。请将该域名添加到代理例外列表或在客户端中添加直连规则：%s' ;;
    m039) I18N_TPL='系统代理已启用：%s (%s)；通过代理：%s' ;;
    m040) I18N_TPL='测试部分通过：主机可直连访问（ping/host/curl），但无法通过浏览器使用的系统代理 %s 访问' ;;
    m041) I18N_TPL='DNS 工具返回 NXDOMAIN，但端到端解析成功：可能存在 IDN/解析器不一致（query=%s）' ;;
    m042) I18N_TPL='测试通过：主机可达，TLS 和 HTTP 均正常' ;;
    m043) I18N_TPL='测试部分通过：主机可达，但 TLS 证书未通过信任校验' ;;
    m044) I18N_TPL='测试失败：存在连通性、解析或 TLS 问题' ;;
    m045) I18N_TPL='SpoofDPI（本地 HTTP 代理）' ;;
    m046) I18N_TPL='brew services stop spoofdpi（并关闭指向 127.0.0.1 的系统代理）' ;;
    m047) I18N_TPL='ByeDPI（ciadpi，本地 SOCKS 代理）' ;;
    m048) I18N_TPL='停止 ciadpi/ByeDPI 并在网络设置中移除 SOCKS 代理' ;;
    m049) I18N_TPL='如果您此前拒绝过权限提示，macOS 不会再次弹窗；若未出现提示，说明该文件夹受系统保护。两种情况下请前往：系统设置 → 隐私与安全性 → 完全磁盘访问权限 → 启用 %s 并重新运行脚本（重置历史授权记录：tccutil reset All%s）' ;;
    m050) I18N_TPL='已拒绝：... 以及另外 %s 项' ;;
    m051) I18N_TPL='%s；...（共 %s 项）' ;;
    m052) I18N_TPL='步骤 7/12（应用配置）：macOS 拒绝访问以下文件夹：%s。未在其中搜索 VPN/代理配置。%s' ;;
    m053) I18N_TPL='配置搜索不完整，已在报告中注明。' ;;
    m054) I18N_TPL='macOS 拒绝访问文件夹（共 %s 个）：' ;;
    m055) I18N_TPL='  ... 以及另外 %s 个（详见报告）' ;;
    m056) I18N_TPL='macOS 不会为这些文件夹弹出授权提示：需在「完全磁盘访问权限」中手动为 %s 授予权限。' ;;
    m057) I18N_TPL='是否立即打开「系统设置」以授予权限？' ;;
    m058) I18N_TPL='1. 在打开的窗口中启用 %s（若列表中没有：点击「+」> 应用程序 > 实用工具 > %s）。' ;;
    m059) I18N_TPL='2. 如果 macOS 提示退出 %s，请选择「以后」，否则诊断将会中断。' ;;
    m060) I18N_TPL='3. 返回此处并按 Enter 键。' ;;
    m061) I18N_TPL='授予权限后请按 Enter 键（或直接按 Enter 跳过并继续）... ' ;;
    m062) I18N_TPL='已获得权限，配置搜索已完整执行。' ;;
    m063) I18N_TPL='权限尚未生效。该权限需要重启 %s 后才能生效：请重启它并重新运行脚本。' ;;
    m064) I18N_TPL='已在「访达」中选中报告文件：您可以直接将其拖入聊天软件或邮件中发送。' ;;
    m065) I18N_TPL='，PF：%s %s（位于 anchor %s）' ;;
    m066) I18N_TPL='DPI 绕过工具 %s 处于活动状态（特征：%s%s）：它会拦截出站流量，可能导致流量绕过 VPN 隧道。停止方法：%s' ;;
    m067) I18N_TPL='已安装 DPI 绕过工具 %s（特征：%s），但当前未运行。如果启动它后出现问题，请停止它：%s' ;;
    m068) I18N_TPL='%s %s（位于 anchor %s）' ;;
    m069) I18N_TPL='PF 正在重定向出站流量（%s）：数据包可能绕过 VPN / 路由表' ;;
    m070) I18N_TPL='独立外部解析器不认识 %s，而系统解析器仅返回私有地址（%s）：这是内部域名，外部查询失败属于正常现象' ;;
    m071) I18N_TPL='tcpdump：未捕获到 DNS/mDNS/LLMNR 流量（或已达到 %s 秒时限）' ;;
    m072) I18N_TPL='在 scutil 中未找到 nameserver' ;;
    m073) I18N_TPL='系统解析器无响应' ;;
    m074) I18N_TPL='所有 DNS 服务器均无响应' ;;
    m075) I18N_TPL='该域名命中了 /etc/resolver 作用域规则' ;;
    m076) I18N_TPL='该域名存在于 /etc/hosts 中' ;;
    m077) I18N_TPL='反证：系统解析器解析成功' ;;
    m078) I18N_TPL='默认路由经由 utun' ;;
    m079) I18N_TPL='发现使用 198.18/15 网段地址的 utun 接口' ;;
    m080) I18N_TPL='存在活动的 utun 接口' ;;
    m081) I18N_TPL='DNS 服务器直连有响应，但系统解析器失败' ;;
    m082) I18N_TPL='本地有进程正在监听 DNS 53 端口' ;;
    m083) I18N_TPL='系统代理已启用' ;;
    m084) I18N_TPL='VPN/过滤类网络扩展处于活动状态' ;;
    m085) I18N_TPL='本地拦截器与解析器故障同时出现' ;;
    m086) I18N_TPL='PF 已启用' ;;
    m087) I18N_TPL='存在 PF block/drop 规则' ;;
    m088) I18N_TPL='过去 1 小时内存在 PF 拦截事件' ;;
    m089) I18N_TPL='解析器返回了私有/保留 IP，而非公共共识结果（%s 个）' ;;
    m090) I18N_TPL='部分解析器返回的 IP 与大多数解析器不一致（%s 个）' ;;
    m091) I18N_TPL='解析结果不一致仅限于 VPN/utun 路径' ;;
    m092) I18N_TPL='VPN 之外也存在解析结果不一致：更可能是本地网络/运营商问题，而非 VPN' ;;
    m093) I18N_TPL='独立外部解析器（非系统配置）也无法解析该域名' ;;
    m094) I18N_TPL='发往外部解析器的 UDP:53 DNS 请求失败，但 DoH (443) 正常：疑似针对 DNS 端口的选择性封锁' ;;
    m095) I18N_TPL='独立解析器响应正常，但系统解析器失败：问题出在本地' ;;
    m096) I18N_TPL='未知' ;;
    m097) I18N_TPL='DPI 绕过工具处于活动状态：%s' ;;
    m098) I18N_TPL='在 anchor 中' ;;
    m099) I18N_TPL='PF 正在重定向出站流量：%s' ;;
    m100) I18N_TPL='DNS 可以解析该域名，但无法建立 TCP 连接' ;;
    m101) I18N_TPL='目标地址为私有地址（%s）：资源位于 VPN 内网，而被拦截的流量却经由物理接口网关发出' ;;
    m102) I18N_TPL='系统代理 %s (%s) 接管了浏览器流量，而目标地址被路由至隧道 %s' ;;
    m103) I18N_TPL='主机直连可打开，通过系统代理无法打开（%s）' ;;
    m104) I18N_TPL='域名由隧道 %s 的 DNS 解析，但发往该地址的流量经由 %s 发出' ;;
    m105) I18N_TPL='另一个隧道（%s）的 DNS 在解析顺序中排在前面且不认识该域名，而所需隧道的 DNS 认识它' ;;
    m106) I18N_TPL='多个接口（包括 utun）存在相同的路由' ;;
    m107) I18N_TPL='同时处于活动状态的隧道/代理数量：%s 个' ;;
    m108) I18N_TPL='DNS 配置/解析器层面存在问题' ;;
    m109) I18N_TPL='即使没有明确的网络封锁，域名也可能无法解析' ;;
    m110) I18N_TPL='通过 VPN/utun 的 DNS 路由存在问题' ;;
    m111) I18N_TPL='DNS 查询可能走了非预期的网络接口' ;;
    m112) I18N_TPL='DNS 流量存在本地拦截/篡改' ;;
    m113) I18N_TPL='本地代理/客户端可能改变了 DNS/代理行为' ;;
    m114) I18N_TPL='过滤策略（PF/防火墙）影响了 DNS' ;;
    m115) I18N_TPL='DNS 查询可能被操作系统规则拦截' ;;
    m116) I18N_TPL='运行 sudo pfctl -a '\''<anchor>'\'' -sr 并停止加载该 anchor 的软件' ;;
    m117) I18N_TPL='DPI 绕过工具（zapret 等）拦截了流量并将其绕过 VPN / 路由表' ;;
    m118) I18N_TPL='虽然 DNS 正常，但访问 VPN 内网（及部分外部）资源的 TCP 80/443 连接会一直挂起直到超时' ;;
    m119) I18N_TPL='%s；然后重新测试' ;;
    m120) I18N_TPL='仅保留一个客户端处于连接状态' ;;
    m121) I18N_TPL='隧道叠加：两个 VPN/代理客户端争抢同一流量' ;;
    m122) I18N_TPL='ping/host 正常，但浏览器打不开网站（或相反）' ;;
    m123) I18N_TPL='保留：%s；修复：%s' ;;
    m124) I18N_TPL='问题出在本机之外：该域名在外部被过滤/不可达，而不仅仅是本地 VPN/DNS 配置问题' ;;
    m125) I18N_TPL='本地设置可能无关：问题在网络/运营商/域名本身一侧' ;;
    m126) I18N_TPL='请从其他设备/网络测试该域名；或手动运行：curl -H '\''accept: application/dns-json'\'' '\''https://cloudflare-dns.com/dns-query?name=<domain>&type=A'\''' ;;
    m127) I18N_TPL='俄罗斯服务（%s）与全球服务（%s）检测到的公网 IP 不同：已启用分流路由 / VPN' ;;
    m128) I18N_TPL='通过系统代理 %s 看到的公网 IP（%s）与直连（%s）不同：浏览器正通过其他出口地址访问网络' ;;
    m129) I18N_TPL='设备 IP 地址' ;;
    m130) I18N_TPL=' （默认路由）' ;;
    m131) I18N_TPL=' （隧道）' ;;
    m132) I18N_TPL='本地' ;;
    m133) I18N_TPL='本地接口 IP：未检测到' ;;
    m134) I18N_TPL='公网 IP：已跳过（--no-external-dns 或 curl 不可用）' ;;
    m135) I18N_TPL='公网（直连，俄罗斯及全球）：%s' ;;
    m136) I18N_TPL='公网（直连，俄罗斯 / 全球）：%s / %s（不一致 — 分流路由）' ;;
    m137) I18N_TPL='公网（直连，俄罗斯 / 全球）：%s / %s' ;;
    m138) I18N_TPL='公网（直连）：俄罗斯和全球检测服务均不可用' ;;
    m139) I18N_TPL='公网（经由代理 %s）：%s' ;;
    m140) I18N_TPL='公网（经由代理 %s，俄罗斯 / 全球）：%s / %s' ;;
    m141) I18N_TPL='针对 %s 的隧道与代理' ;;
    m142) I18N_TPL='其 DNS 被优先询问且不认识该域名' ;;
    m143) I18N_TPL='接管了发往该地址的流量' ;;
    m144) I18N_TPL='浏览器将请求发给它，导致流量绕过 VPN' ;;
    m145) I18N_TPL='保留' ;;
    m146) I18N_TPL='冲突' ;;
    m147) I18N_TPL='不影响此域名' ;;
    m148) I18N_TPL='诊断报告将收集以下数据' ;;
    m149) I18N_TPL='网络设置：DNS、系统代理、路由表及 PF 防火墙规则' ;;
    m150) I18N_TPL='设备 IP 地址：本地接口 IP（IPv4/IPv6、网关、DHCP）以及通过俄罗斯和全球服务获取的外部公网 IP' ;;
    m151) I18N_TPL='VPN/代理应用：运行中的进程、启动服务以及配置文件夹名称（不读取文件内容）' ;;
    m152) I18N_TPL='诊断信息：经筛选的 DNS/NetworkExtension 日志及简短的 DNS 抓包' ;;
    m153) I18N_TPL='报告仅保存在本地（%s），绝不会自动上传。分享前请注意报告中包含您的 IP 地址。' ;;
    m154) I18N_TPL='您是否同意收集以上数据并生成报告？' ;;
    m155) I18N_TPL='已取消：未创建报告文件。' ;;
    m156) I18N_TPL='无效的 --domain：必须使用 name.zone 格式' ;;
    m157) I18N_TPL='macOS DNS / VPN / 代理诊断工具' ;;
    m158) I18N_TPL='用户：%s' ;;
    m159) I18N_TPL='主机：%s   脚本版本：%s' ;;
    m160) I18N_TPL='>> DNS+VPN/代理完整诊断（%s）' ;;
    m161) I18N_TPL='要检测的域名' ;;
    m162) I18N_TPL='支持拉丁或西里尔字母，格式为 name.zone（例如 example.com）。' ;;
    m163) I18N_TPL='无可用终端以输入域名，请通过 --domain=<host> 参数指定。' ;;
    m164) I18N_TPL='未输入域名，请重试。' ;;
    m165) I18N_TPL='无效域名：必须使用 name.zone 格式（不允许无标签的单个点）。' ;;
    m166) I18N_TPL='非 ASCII (IDN) 域名' ;;
    m167) I18N_TPL='用于 DNS 查询的 Punycode：%s → %s' ;;
    m168) I18N_TPL='需要 python3，但在未安装 Command Line Tools 时 /usr/bin/python3 不可用。' ;;
    m169) I18N_TPL='转为安装 Homebrew + python3。' ;;
    m170) I18N_TPL='非 ASCII 域名需要 python3，但未找到。' ;;
    m171) I18N_TPL='是否安装 Homebrew 和 python3？' ;;
    m172) I18N_TPL='非 ASCII 域名需要 python3（用于将域名转换为 punycode），而此 Mac 尚未安装 Homebrew。\n安装将自动进行，可能需要几分钟时间。' ;;
    m173) I18N_TPL='正在安装 Homebrew...' ;;
    m174) I18N_TPL='是否通过 Homebrew 安装 python3？' ;;
    m175) I18N_TPL='用于将非 ASCII 域名转换为 punycode。' ;;
    m176) I18N_TPL='正在通过 Homebrew 安装 python3' ;;
    m177) I18N_TPL='python3 安装完成' ;;
    m178) I18N_TPL='无法通过 Homebrew 安装 python3' ;;
    m179) I18N_TPL='无法自动将该域名转换为 punycode。' ;;
    m180) I18N_TPL='用于 DNS 查询的 Punycode 域名' ;;
    m181) I18N_TPL='例如 xn--... 直接按 Enter 键可保留原域名。' ;;
    m182) I18N_TPL='使用手动指定的查询域名：%s' ;;
    m183) I18N_TPL='1/12 收集 DNS 设置（scutil）' ;;
    m184) I18N_TPL='获取单次快照：scutil --dns' ;;
    m185) I18N_TPL='读取系统代理：scutil --proxy' ;;
    m186) I18N_TPL='记录基础解析器信息（nameserver_count）' ;;
    m187) I18N_TPL='>> scutil --dns（DNS 设置）' ;;
    m188) I18N_TPL='\n>> scutil --proxy（代理）' ;;
    m189) I18N_TPL='2/12 PF：状态/anchor/规则' ;;
    m190) I18N_TPL='读取 pfctl：info / anchors / rules' ;;
    m191) I18N_TPL='遍历所有 anchor（含 com.apple/*）：查找 route-to/rdr/divert' ;;
    m192) I18N_TPL='记录 PF 是否已启用' ;;
    m193) I18N_TPL='\n>> PF：状态、anchor、规则' ;;
    m194) I18N_TPL='\n>> PF_ANCHOR_RULES（每个 anchor 的 nat/rdr + filter）' ;;
    m195) I18N_TPL='3/12 VPN/代理网络扩展' ;;
    m196) I18N_TPL='检查 neagent（若可用）' ;;
    m197) I18N_TPL='读取 systemextensionsctl list' ;;
    m198) I18N_TPL='\n>> VPN/代理网络扩展' ;;
    m199) I18N_TPL='未找到 neagent，跳过' ;;
    m200) I18N_TPL='\n>> systemextensionsctl list' ;;
    m201) I18N_TPL='4/12 VPN/代理/PF 进程' ;;
    m202) I18N_TPL='通过 pgrep 查找 VPN/Proxy/Filter/DPI 绕过进程' ;;
    m203) I18N_TPL='\n>> VPN/代理/PF 进程' ;;
    m204) I18N_TPL='5/12 启动服务' ;;
    m205) I18N_TPL='检查 launchctl（用户级 + 系统级）及 VPN/代理/DPI 绕过服务的 plist' ;;
    m206) I18N_TPL='\n>> 启动服务（launchd）VPN/代理' ;;
    m207) I18N_TPL='\n>> 启动服务（launchd，系统域）' ;;
    m208) I18N_TPL='\n>> 启动服务 plist' ;;
    m209) I18N_TPL='6/12 DNS 流量与 PF 拦截' ;;
    m210) I18N_TPL='短时捕获 DNS/mDNS/LLMNR 流量：tcpdump' ;;
    m211) I18N_TPL='查找过去 1 小时内的 PF 拦截事件' ;;
    m212) I18N_TPL='\n>> DNS 流量（30 个数据包）' ;;
    m213) I18N_TPL='\n>> PF 拦截（1 小时）' ;;
    m214) I18N_TPL='过去 1 小时内未发现 PF 拦截事件' ;;
    m215) I18N_TPL='7/12 应用配置' ;;
    m216) I18N_TPL='按 ~/Library 中的文件夹名称查找 VPN/代理配置（不读取文件内容）。' ;;
    m217) I18N_TPL='若部分文件夹无权访问，脚本会提示授予权限（macOS 也可能自行弹窗）；否则此步骤将不完整。' ;;
    m218) I18N_TPL='扫描常见的 VPN/代理应用配置路径' ;;
    m219) I18N_TPL='查找 DPI 绕过工具（ZapretMac、zapret、SpoofDPI、ByeDPI）' ;;
    m220) I18N_TPL='\n>> 应用配置' ;;
    m221) I18N_TPL='8/12 本地端口监听' ;;
    m222) I18N_TPL='检查占用 /dev/pf 的进程' ;;
    m223) I18N_TPL='检查 DNS/代理端口上的 TCP LISTEN 与 UDP 套接字' ;;
    m224) I18N_TPL='\n>> /dev/pf 占用进程' ;;
    m225) I18N_TPL='\n>> 代理/DNS TCP 端口（LISTEN）' ;;
    m226) I18N_TPL='\n>> DNS UDP 套接字' ;;
    m227) I18N_TPL='9/12 网络服务与代理' ;;
    m228) I18N_TPL='遍历网络服务' ;;
    m229) I18N_TPL='读取每个服务的 DNS/代理/PAC/例外列表' ;;
    m230) I18N_TPL='\n>> 网络服务' ;;
    m231) I18N_TPL='\n--- 服务：%s ---' ;;
    m232) I18N_TPL='10/12 DNS 解析器与网络扩展日志' ;;
    m233) I18N_TPL='筛选后的 mDNSResponder 日志（query/fail/timeout）' ;;
    m234) I18N_TPL='筛选后的 NetworkExtension 日志（dns/proxy/tunnel/fail）' ;;
    m235) I18N_TPL='\n>> mDNSResponder 日志（3 分钟）' ;;
    m236) I18N_TPL='\n>> 网络扩展日志（3 分钟）' ;;
    m237) I18N_TPL='11/12 DNS 可用性检查' ;;
    m238) I18N_TPL='从 scutil/networksetup/resolv.conf 收集 DNS 服务器' ;;
    m239) I18N_TPL='读取默认路由与 utun 清单（RFC198.18 标记）' ;;
    m240) I18N_TPL='读取路由表：netstat -rn' ;;
    m241) I18N_TPL='通过各 DNS 服务器与系统解析器检查域名 (A)' ;;
    m242) I18N_TPL='\n>> DNS 可用性（%s）' ;;
    m243) I18N_TPL='无' ;;
    m244) I18N_TPL='发现的 DNS 服务器：%s' ;;
    m245) I18N_TPL='\n>> 路由表（netstat -rn）' ;;
    m246) I18N_TPL='note=默认路由中的 utun 仅出现在常规/偏 IPv6 的 netstat 视图中；这在 macOS 上可能是正常现象' ;;
    m247) I18N_TPL='\n>> INTERFACE_IP_ADDRESSES（活动的 IPv4/IPv6）' ;;
    m248) I18N_TPL='默认接口 %s 为链路本地地址（%s）：DHCP 未分配 IP' ;;
    m249) I18N_TPL='\n>> UTUN 接口（清单）' ;;
    m250) I18N_TPL='默认路由经由 %s，隧道地址为 %s（198.18/15）' ;;
    m251) I18N_TPL='\n>> Wi-Fi 手动 DNS/代理' ;;
    m252) I18N_TPL='Wi-Fi DNS：未手动设置（DHCP/自动）' ;;
    m253) I18N_TPL='Wi-Fi DNS：手动设置 -> %s' ;;
    m254) I18N_TPL='未知' ;;
    m255) I18N_TPL='Wi-Fi HTTP 代理：%s' ;;
    m256) I18N_TPL='Wi-Fi HTTPS 代理：%s' ;;
    m257) I18N_TPL='Wi-Fi PAC：%s' ;;
    m258) I18N_TPL='成功 %s [A] status=%s answers=%s ips=%s' ;;
    m259) I18N_TPL='失败 %s [A] reason=%s answers=%s' ;;
    m260) I18N_TPL='成功 系统解析器 [A] status=%s answers=%s ips=%s' ;;
    m261) I18N_TPL='失败 系统解析器 [A] reason=%s answers=%s' ;;
    m262) I18N_TPL='系统解析器无法解析 %s (A)' ;;
    m263) I18N_TPL='失败 %s [A] reason=%s' ;;
    m264) I18N_TPL='成功 %s [A]' ;;
    m265) I18N_TPL='失败 系统解析器 [A]' ;;
    m266) I18N_TPL='系统解析器无法解析 %s (nslookup)' ;;
    m267) I18N_TPL='成功 系统解析器 [A]' ;;
    m268) I18N_TPL='未找到 dig/nslookup，跳过 DNS 检查' ;;
    m269) I18N_TPL='12/12 启发式分析、作用域探测与最终分类' ;;
    m270) I18N_TPL='应用成因启发式规则（proxy/pf/hosts/resolver/utun）' ;;
    m271) I18N_TPL='SCUTIL_SCOPED_NS_PROBE：通过作用域 nameserver 检查域名' ;;
    m272) I18N_TPL='隧道叠加：系统代理与 VPN 路由对比、utun 归属进程、浏览器经由代理的路径' ;;
    m273) I18N_TPL='生成 DNS_ONLY_RESULT、E2E_RESULT、PRIMARY_CLASSIFICATION 与 EVIDENCE_MATRIX' ;;
    m274) I18N_TPL='在 scutil --dns 中未发现 DNS 服务器' ;;
    m275) I18N_TPL='PF 已启用且存在 block/drop 规则：可能存在 DNS 过滤' ;;
    m276) I18N_TPL='本地进程正在监听 53 端口，且系统 DNS 指向它们：%s' ;;
    m277) I18N_TPL='端口 53 被 %s占用，但系统 DNS 并未指向它：这不会影响域名解析（通常为 lima/docker 端口转发）' ;;
    m278) I18N_TPL='/etc/resolver 中存在自定义解析器文件' ;;
    m279) I18N_TPL='\n>> /etc/resolver（文件）' ;;
    m280) I18N_TPL='%s 命中了自定义的 /etc/resolver 作用域规则' ;;
    m281) I18N_TPL='/etc/hosts 中存在自定义条目' ;;
    m282) I18N_TPL='在 /etc/hosts 中找到域名 %s' ;;
    m283) I18N_TPL='VPN/过滤类网络扩展处于活动状态：可能存在 DNS 过滤' ;;
    m284) I18N_TPL='活动的 utun 接口（UP+RUNNING+inet）：%s' ;;
    m285) I18N_TPL='经由 utun 的默认路由（IPv4 netstat -f inet）：%s' ;;
    m286) I18N_TPL='经由 utun 的默认路由（route get）：%s' ;;
    m287) I18N_TPL='\n>> DNS 问题的可能原因' ;;
    m288) I18N_TPL='启发式规则未发现明显原因' ;;
    m289) I18N_TPL='\n>> 报告不完整：检查受限项' ;;
    m290) I18N_TPL='\n>> 仅供参考（非问题项）' ;;
    m291) I18N_TPL='检查结果' ;;
    m292) I18N_TPL='直连（ping、host、curl、不走代理的应用）：主机可打开' ;;
    m293) I18N_TPL='直连（ping、host、curl、不走代理的应用）：主机无法打开' ;;
    m294) I18N_TPL='通过系统代理 %s（浏览器）：主机可打开' ;;
    m295) I18N_TPL='通过系统代理 %s（浏览器）：主机无法打开' ;;
    m296) I18N_TPL='启发式分析未发现明显的 DNS 问题。' ;;
    m297) I18N_TPL='可能存在的问题' ;;
    m298) I18N_TPL='仅供参考（非问题项）' ;;
    m299) I18N_TPL='报告不完整：部分检查未执行' ;;
    m300) I18N_TPL='报告' ;;
    m301) I18N_TPL='已保存至：%s%s%s' ;;
    m302) I18N_TPL='磁盘访问权限' ;;
    m303) I18N_TPL='为 %s 授予的「完全磁盘访问权限」仅在脚本运行期间需要。' ;;
    m304) I18N_TPL='您可以将其关闭：系统设置 > 隐私与安全性 > 完全磁盘访问权限 > 关闭 %s 的开关。' ;;
    *) I18N_TPL="" ;;
  esac
}
# shellcheck disable=SC2088
i18n_tr() {
  case "$1" in
    m001) I18N_TPL='Bilinmeyen argüman: %s (bkz. --help)' ;;
    m002) I18N_TPL='Bütünlük doğrulaması başarısız. İşlem durduruluyor (--verify-integrity).' ;;
    m003) I18N_TPL='Bütünlük doğrulaması başarılı (checksums.txt).' ;;
    m004) I18N_TPL='Betiğin yanında scripts/integrity-lib.sh bulunamadı: --verify-integrity bu çalıştırma modunda kullanılamaz (örneğin curl | bash ile).' ;;
    m005) I18N_TPL='Yönetici hakları gerekiyor' ;;
    m006) I18N_TPL='Şimdi macOS hesabınızın yerel parolası (oturum açarken kullandığınız parola) istenecektir.' ;;
    m007) I18N_TPL='Siz yazarken karakterler görünmez, bu normaldir. Bitirdiğinizde Enter tuşuna basın.' ;;
    m008) I18N_TPL='Mac hesap parolası: ' ;;
    m009) I18N_TPL='sudo oturumu önceden alınamadı. Tanılama sırasında parolanız tekrar istenebilir.' ;;
    m010) I18N_TPL='evet (otomatik, --yes)' ;;
    m011) I18N_TPL='Lütfen y veya n girin.' ;;
    m012) I18N_TPL='DNS sunucusu %s, %s (A) alan adını çözemiyor: %s' ;;
    m013) I18N_TPL='%s yalnızca VPN (utun) üzerinden çözülüyor; diğer DNS sunucuları bunu bilmiyor: split DNS için beklenen durum: %s' ;;
    m014) I18N_TPL='DNS sunucuları %s alan adını bilmiyor (NXDOMAIN/NODATA), ancak sistem çözümleyicisi bunu çözüyor: split DNS için beklenen durum: %s' ;;
    m015) I18N_TPL='üst süreç' ;;
    m016) I18N_TPL='bu VPN'\''in profilinde DNS sunucusu alımını devre dışı bırakın (OpenVPN: pull-filter ignore "dhcp-option DNS") veya yöneticisinden yalnızca kendi alan adları için DNS göndermesini isteyin' ;;
    m017) I18N_TPL='tünelin [Interface] bölümünden DNS = satırını kaldırın' ;;
    m018) I18N_TPL='tailscale set --accept-dns=false' ;;
    m019) I18N_TPL='istemcide DNS yakalama / fake-ip özelliğini kapatın veya alan adı için bir direct DNS kuralı ekleyin' ;;
    m020) I18N_TPL='istemci yönlendirmesinde alan adı ve özel ağlar (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) için bir direct kuralı ekleyin' ;;
    m021) I18N_TPL='bu ağı tünelden hariç tutun (split tunneling) veya tüm trafiği bu tünelden göndermeyi durdurun' ;;
    m022) I18N_TPL='içinde yalnızca kendi ağları için split tunneling / split DNS yapılandırın' ;;
    m023) I18N_TPL=' (çözümleyici bu tünele dolaylı olarak atanmıştır: kendi DNS'\''i olmayan tek VPN tünelidir)' ;;
    m024) I18N_TPL='sistem proxy'\''si' ;;
    m025) I18N_TPL='gereken tünel' ;;
    m026) I18N_TPL='gereken tünel' ;;
    m027) I18N_TPL='Tünel çakışması (DNS): sistem çözümleyicisi önce %s sunucusuna (%s%s, sıra %s) soruyor ve bu sunucu %s alan adını bilmiyor. %s DNS'\''i bunu biliyor ancak ona ulaşılamıyor. Koruyun: %s. %s: %s ile çalışırken bağlantısını kesin veya %s.' ;;
    m028) I18N_TPL='bilinmiyor (lsof hiçbir utun_control soketi döndürmedi)' ;;
    m029) I18N_TPL='uzak proxy' ;;
    m030) I18N_TPL='bilinmiyor (portu dinleyen süreç bulunamadı)' ;;
    m031) I18N_TPL='Tünel çakışması: %s, %s%s tünelinin DNS'\''i tarafından çözülüyor ancak %s adresine giden trafik başka bir tünele (%s%s) yönleniyor. İstemcilerden birinin bağlantısını kesin veya bu ağı ikinci tünelden hariç tutun (split tunneling).' ;;
    m032) I18N_TPL='%s, VPN DNS (%s) tarafından çözülüyor ancak %s adresine VPN rotası yok: trafik tüneli atlayarak %s üzerinden gidiyor' ;;
    m033) I18N_TPL='servis' ;;
    m034) I18N_TPL='Otomatik proxy yapılandırması (PAC) etkin: %s. Tarayıcı yolu PAC betiğine bağlıdır; bu betik onu değerlendirmez. %s alan adının içinde DIRECT olarak gidip gitmediğini elle kontrol edin.' ;;
    m035) I18N_TPL='Sistem proxy'\''si %s (%s) etkin, ancak %s istisnalar listesinde: tarayıcılar doğrudan bağlanıyor' ;;
    m036) I18N_TPL='Tarayıcılar %s adresine %s (%s) sistem proxy'\''si üzerinden ulaşıyor: bu yol çalışıyor' ;;
    m037) I18N_TPL='Tünel çakışması: %s (%s) yalnızca %s%s tüneli üzerinden erişilebilir, ancak tarayıcılar istekleri %s (%s) sistem proxy'\''sine gönderiyor ve bu proxy istekleri bu tünelin dışından yönlendiriyor. Doğrudan (ping/host/curl) ana bilgisayar açılıyor, proxy üzerinden açılmıyor (%s). Çözüm: proxy istemcisinde %s alan adı için bir direct kuralı ekleyin (yalnızca IP'\''ye göre değil, alan adına göre kural), veya bunu proxy istisnalarına ekleyin: %s (istemci yeniden bağlandığında bunun üzerine yazabilir) ya da VPN ile çalışırken o istemcinin sistem proxy'\''sini kapatın.' ;;
    m038) I18N_TPL='Sistem proxy'\''si %s (%s), https://%s (%s) isteğini geçirmiyor, oysa doğrudan ana bilgisayar çalışıyor: tarayıcılar bunu açamayacaktır. Alan adını proxy istisnalarına veya istemcide bir direct kuralına ekleyin: %s' ;;
    m039) I18N_TPL='Sistem proxy'\''si etkin: %s (%s); proxy üzerinden: %s' ;;
    m040) I18N_TPL='TEST KISMEN BAŞARILI: ana bilgisayara doğrudan (ping/host/curl) erişilebiliyor, ancak tarayıcıların kullandığı %s sistem proxy'\''si üzerinden erişilemiyor' ;;
    m041) I18N_TPL='DNS araçları NXDOMAIN döndürdü ancak e2e çözümleme başarılı oldu: olası IDN/çözümleyici uyuşmazlığı (query=%s)' ;;
    m042) I18N_TPL='TEST BAŞARILI: ana bilgisayar erişilebilir, TLS ve HTTP sorunsuz' ;;
    m043) I18N_TPL='TEST KISMEN BAŞARILI: ana bilgisayar erişilebilir, ancak TLS sertifikası güven denetiminden geçemedi' ;;
    m044) I18N_TPL='TEST BAŞARISIZ: erişilebilirlik, çözümleme veya TLS ile ilgili sorunlar var' ;;
    m045) I18N_TPL='SpoofDPI (yerel HTTP proxy)' ;;
    m046) I18N_TPL='brew services stop spoofdpi (ve 127.0.0.1 üzerindeki sistem proxy'\''sini kapatın)' ;;
    m047) I18N_TPL='ByeDPI (ciadpi, yerel SOCKS proxy)' ;;
    m048) I18N_TPL='ciadpi/ByeDPI'\''yi durdurun ve ağ ayarlarından SOCKS proxy'\''sini kaldırın' ;;
    m049) I18N_TPL='İstemi daha önce reddettiyseniz macOS tekrar sormaz. İstem görünmediyse klasör sistem tarafından korunuyordur. Her iki durumda da: Sistem Ayarları → Gizlilik ve Güvenlik → Tam Disk Erişimi → %s için izni etkinleştirin ve betiği tekrar çalıştırın (önceki kararları sıfırlamak için: tccutil reset All%s)' ;;
    m050) I18N_TPL='reddedildi: ... ve %s tane daha' ;;
    m051) I18N_TPL='%s; ... (toplam %s)' ;;
    m052) I18N_TPL='Adım 7/12 (uygulama yapılandırmaları): macOS şu klasörlere erişimi reddetti: %s. Bu klasörlerde VPN/proxy yapılandırmaları aranmadı. %s' ;;
    m053) I18N_TPL='Yapılandırma araması eksik; bu durum raporda belirtilmiştir.' ;;
    m054) I18N_TPL='macOS klasörlere erişimi reddetti (%s):' ;;
    m055) I18N_TPL='  ... ve %s tane daha (rapora bakın)' ;;
    m056) I18N_TPL='macOS bu klasörler için istem göstermez: erişim, %s için '\''Tam Disk Erişimi'\'' üzerinden elle verilir.' ;;
    m057) I18N_TPL='Sistem Ayarları açılsın ve erişim şimdi verilsin mi?' ;;
    m058) I18N_TPL='1. Açılan pencerede %s için izni etkinleştirin (listede yoksa: '\''+'\'' > Uygulamalar > İzlenceler > %s).' ;;
    m059) I18N_TPL='2. macOS %s uygulamasından çıkmanızı önerirse '\''Daha Sonra'\'' seçeneğini seçin, aksi halde tanılama kesintiye uğrar.' ;;
    m060) I18N_TPL='3. Buraya geri dönün ve Enter tuşuna basın.' ;;
    m061) I18N_TPL='Erişim verildiğinde (veya erişim olmadan devam etmek için) Enter tuşuna basın... ' ;;
    m062) I18N_TPL='Erişim verildi, yapılandırma araması eksiksiz tamamlandı.' ;;
    m063) I18N_TPL='Erişim henüz etkin değil. İzin, %s yeniden başlatıldıktan sonra geçerli olur: yeniden başlatın ve betiği tekrar çalıştırın.' ;;
    m064) I18N_TPL='Rapor Finder içinde seçili olarak gösterildi: bir mesajlaşma uygulamasına veya e-postaya sürükleyebilirsiniz.' ;;
    m065) I18N_TPL=', PF: %s %s (anchor: %s)' ;;
    m066) I18N_TPL='DPI atlatma aracı %s etkin (belirtiler: %s%s): giden trafiği yakalar ve VPN tünelinin dışından gönderebilir. Durdurmak için: %s' ;;
    m067) I18N_TPL='DPI atlatma aracı %s kurulu (belirtiler: %s) ancak şu an etkin değil. Başladıktan sonra sorunlar ortaya çıkarsa durdurun: %s' ;;
    m068) I18N_TPL='%s %s (anchor: %s)' ;;
    m069) I18N_TPL='PF giden trafiği yönlendiriyor (%s): paketler VPN / yönlendirme tablosunu atlayabilir' ;;
    m070) I18N_TPL='Bağımsız harici çözümleyiciler %s alan adını bilmiyor, sistem çözümleyicisi ise yalnızca özel adresler döndürüyor (%s): bu bir dahili alan adıdır, bu nedenle dışarıdan başarısız olması beklenir' ;;
    m071) I18N_TPL='tcpdump: DNS/mDNS/LLMNR trafiği yok (veya %ss zaman sınırı doldu)' ;;
    m072) I18N_TPL='scutil içinde nameserver bulunamadı' ;;
    m073) I18N_TPL='sistem çözümleyicisi yanıt vermiyor' ;;
    m074) I18N_TPL='tüm DNS sunucuları yanıt vermiyor' ;;
    m075) I18N_TPL='alan adı için bir /etc/resolver kapsamı geçerli' ;;
    m076) I18N_TPL='alan adı /etc/hosts içinde mevcut' ;;
    m077) I18N_TPL='karşı kanıt: sistem çözümleyicisi başarılı oldu' ;;
    m078) I18N_TPL='utun üzerinden varsayılan rota' ;;
    m079) I18N_TPL='198.18/15 aralığından adrese sahip utun bulundu' ;;
    m080) I18N_TPL='etkin utun arayüzleri mevcut' ;;
    m081) I18N_TPL='DNS sunucuları doğrudan yanıt veriyor ancak sistem çözümleyicisi başarısız oluyor' ;;
    m082) I18N_TPL='yerel bir süreç DNS 53 portunu dinliyor' ;;
    m083) I18N_TPL='sistem proxy'\''si etkin' ;;
    m084) I18N_TPL='VPN/filtreleme ağ uzantıları etkin' ;;
    m085) I18N_TPL='yerel yakalayıcı, çözümleyici hatasıyla çakışıyor' ;;
    m086) I18N_TPL='PF etkin' ;;
    m087) I18N_TPL='PF block/drop kuralları mevcut' ;;
    m088) I18N_TPL='son bir saatte PF engelleme olayları var' ;;
    m089) I18N_TPL='çözümleyici(ler) genel mutabakat yerine özel/ayrılmış IP döndürüyor (%s)' ;;
    m090) I18N_TPL='bazı çözümleyiciler çoğunluktan farklı bir IP ile yanıt veriyor (%s)' ;;
    m091) I18N_TPL='yanıt uyuşmazlığı VPN/utun yollarıyla sınırlı' ;;
    m092) I18N_TPL='VPN dışındaki yanıt uyuşmazlığı: muhtemelen VPN değil, yerel ağ/ISS kaynaklı' ;;
    m093) I18N_TPL='bağımsız harici çözümleyiciler (sistem yapılandırmasından olmayan) de alan adını çözemiyor' ;;
    m094) I18N_TPL='harici çözümleyicilere UDP:53 üzerinden DNS başarısız oluyor ancak DoH (443) çalışıyor: DNS portunun seçici olarak engellenmesine benziyor' ;;
    m095) I18N_TPL='bağımsız çözümleyiciler normal yanıt veriyor ancak sistem çözümleyicisi vermiyor: sorun yerel' ;;
    m096) I18N_TPL='bilinmiyor' ;;
    m097) I18N_TPL='DPI atlatma aracı etkin: %s' ;;
    m098) I18N_TPL='anchor içinde' ;;
    m099) I18N_TPL='PF giden trafiği yönlendiriyor: %s' ;;
    m100) I18N_TPL='DNS alan adını çözüyor ancak TCP bağlantısı kurulamıyor' ;;
    m101) I18N_TPL='hedef adres özel (%s): kaynak VPN arkasında, yakalanan trafik ise fiziksel arayüz ağ geçidinden çıkıyor' ;;
    m102) I18N_TPL='sistem proxy'\''si %s (%s) tarayıcı trafiğini alıyor, hedef adres ise %s tüneline yönlendiriliyor' ;;
    m103) I18N_TPL='ana bilgisayar doğrudan açılıyor, sistem proxy'\''si üzerinden açılmıyor (%s)' ;;
    m104) I18N_TPL='ad %s tünelinin DNS'\''i tarafından çözülüyor ancak adrese giden trafik %s üzerinden geçiyor' ;;
    m105) I18N_TPL='başka bir tünelin DNS'\''i (%s) çözümleyici sırasında ilk sırada yer alıyor ve alan adını bilmiyor, gereken tünelin DNS'\''i ise biliyor' ;;
    m106) I18N_TPL='utun dahil birkaç arayüzde aynı rotalar mevcut' ;;
    m107) I18N_TPL='aynı anda %s tünel/proxy etkin' ;;
    m108) I18N_TPL='DNS yapılandırması/çözümleyici düzeyinde sorun' ;;
    m109) I18N_TPL='Açık ağ engellemeleri olmasa bile ad çözülemeyebilir' ;;
    m110) I18N_TPL='VPN/utun üzerinden DNS yönlendirme sorunu' ;;
    m111) I18N_TPL='DNS sorguları beklenmedik bir arayüzden çıkabilir' ;;
    m112) I18N_TPL='DNS trafiğinin yerel olarak yakalanması/değiştirilmesi' ;;
    m113) I18N_TPL='Yerel bir aracı DNS/proxy davranışını değiştirebilir' ;;
    m114) I18N_TPL='Filtreleme politikaları (PF/güvenlik duvarı) DNS'\''i etkiliyor' ;;
    m115) I18N_TPL='DNS sorguları işletim sistemi kuralları tarafından engellenebilir' ;;
    m116) I18N_TPL='sudo pfctl -a '\''<anchor>'\'' -sr ve anchor'\''ı yükleyen yazılımı durdurun' ;;
    m117) I18N_TPL='Bir DPI atlatma aracı (zapret ve benzerleri) trafiği yakalayıp VPN / yönlendirme tablosunun dışından gönderiyor' ;;
    m118) I18N_TPL='DNS sorunsuz olmasına rağmen VPN arkasındaki kaynaklara (ve bazı harici kaynaklara) TCP 80/443 bağlantısı zaman aşımına kadar takılıyor' ;;
    m119) I18N_TPL='%s; ardından testi tekrarlayın' ;;
    m120) I18N_TPL='yalnızca tek bir istemciyi bağlı bırakın' ;;
    m121) I18N_TPL='Tünel çakışması: iki VPN/proxy istemcisi aynı trafik için rekabet ediyor' ;;
    m122) I18N_TPL='ping/host çalışıyor ancak site tarayıcıda açılmıyor (veya tam tersi)' ;;
    m123) I18N_TPL='koruyun: %s; çözüm: %s' ;;
    m124) I18N_TPL='Sorun bu makinenin dışında: alan adı yalnızca yerel VPN/DNS yapılandırması nedeniyle değil, dışarıdan da filtreleniyor/erişilemiyor' ;;
    m125) I18N_TPL='Yerel ayarlar ilgisiz olabilir: sorun ağ/ISS/alan adı tarafında' ;;
    m126) I18N_TPL='alan adını başka bir cihazdan/ağdan kontrol edin; elle: curl -H '\''accept: application/dns-json'\'' '\''https://cloudflare-dns.com/dns-query?name=<domain>&type=A'\''' ;;
    m127) I18N_TPL='Harici IP, Rus (%s) ve küresel (%s) servisler arasında farklılık gösteriyor: split routing / VPN etkin' ;;
    m128) I18N_TPL='Sistem proxy'\''si %s (%s) üzerinden harici IP, doğrudan IP'\''den (%s) farklı: tarayıcılar farklı bir adresten çıkış yapıyor' ;;
    m129) I18N_TPL='Cihaz IP adresleri' ;;
    m130) I18N_TPL=' (varsayılan rota)' ;;
    m131) I18N_TPL=' (tünel)' ;;
    m132) I18N_TPL='Yerel' ;;
    m133) I18N_TPL='Yerel arayüz IP'\''leri: algılanamadı' ;;
    m134) I18N_TPL='Harici IP: atlandı (--no-external-dns veya curl kullanılamıyor)' ;;
    m135) I18N_TPL='Harici (doğrudan, RU ve küresel): %s' ;;
    m136) I18N_TPL='Harici (doğrudan, RU / küresel): %s / %s (farklı — split routing)' ;;
    m137) I18N_TPL='Harici (doğrudan, RU / küresel): %s / %s' ;;
    m138) I18N_TPL='Harici (doğrudan): hem Rus hem de küresel servislerden alınamadı' ;;
    m139) I18N_TPL='Harici (proxy %s üzerinden): %s' ;;
    m140) I18N_TPL='Harici (proxy %s üzerinden, RU / küresel): %s / %s' ;;
    m141) I18N_TPL='%s için tüneller ve proxy'\''ler' ;;
    m142) I18N_TPL='DNS'\''i ilk sorulan sunucu ve alan adını bilmiyor' ;;
    m143) I18N_TPL='adrese giden trafiği alıyor' ;;
    m144) I18N_TPL='tarayıcılar istekleri buna gönderiyor, o da VPN'\''in dışından yönlendiriyor' ;;
    m145) I18N_TPL='koru' ;;
    m146) I18N_TPL='çakışıyor' ;;
    m147) I18N_TPL='bu alan adını etkilemiyor' ;;
    m148) I18N_TPL='Tanılama raporu için toplanan veriler' ;;
    m149) I18N_TPL='Ağ ayarları: DNS, sistem proxy'\''leri, yönlendirme tablosu ve PF güvenlik duvarı kuralları' ;;
    m150) I18N_TPL='Cihaz IP adresleri: yerel arayüz IP'\''leri (IPv4/IPv6, ağ geçidi, DHCP) ve Rus ile küresel servisler üzerinden harici genel IP'\''ler' ;;
    m151) I18N_TPL='VPN/proxy uygulamaları: çalışan süreçler, başlatma servisleri ve yapılandırma klasör adları (dosya içerikleri okunmaz)' ;;
    m152) I18N_TPL='Tanılama: filtrelenmiş DNS/NetworkExtension günlükleri ve kısa bir DNS paket yakalaması' ;;
    m153) I18N_TPL='Rapor yalnızca yerel olarak kaydedilir (%s) ve asla otomatik olarak yüklenmez. Paylaşmadan önce IP adreslerinizi içerdiğini unutmayın.' ;;
    m154) I18N_TPL='Bu verilerin toplanmasını ve raporun oluşturulmasını onaylıyor musunuz?' ;;
    m155) I18N_TPL='İptal edildi: rapor dosyası oluşturulmadı.' ;;
    m156) I18N_TPL='Geçersiz --domain: ad.uzanti biçimi gereklidir' ;;
    m157) I18N_TPL='macOS için DNS / VPN / Proxy tanılaması' ;;
    m158) I18N_TPL='Kullanıcı: %s' ;;
    m159) I18N_TPL='Ana bilgisayar: %s   Betik sürümü: %s' ;;
    m160) I18N_TPL='>> DNS+VPN/Proxy tam tanılama (%s)' ;;
    m161) I18N_TPL='Kontrol edilecek alan adı' ;;
    m162) I18N_TPL='Latin veya Kiril harfleriyle, ad.uzanti biçiminde (örneğin example.com).' ;;
    m163) I18N_TPL='Alan adı girmek için terminal yok. --domain=<host> ile belirtin.' ;;
    m164) I18N_TPL='Alan adı girilmedi. Tekrar deneyin.' ;;
    m165) I18N_TPL='Geçersiz alan adı: ad.uzanti biçimi gereklidir (etiketsiz tek bir nokta kabul edilmez).' ;;
    m166) I18N_TPL='ASCII olmayan (IDN) alan adı' ;;
    m167) I18N_TPL='DNS sorguları için punycode: %s → %s' ;;
    m168) I18N_TPL='python3 gerekiyor, ancak /usr/bin/python3 Command Line Tools olmadan kullanılamıyor.' ;;
    m169) I18N_TPL='Homebrew + python3 kurulumuna geçiliyor.' ;;
    m170) I18N_TPL='ASCII olmayan bir alan adı için python3 gerekiyor, ancak bulunamadı.' ;;
    m171) I18N_TPL='Homebrew ve python3 kurulsun mu?' ;;
    m172) I18N_TPL='ASCII olmayan bir alan adı için python3 gerekir (alan adını punycode biçimine dönüştürür) ve bu Mac'\''te Homebrew kurulu değil.\nKurulum otomatiktir ve birkaç dakika sürebilir.' ;;
    m173) I18N_TPL='Homebrew kuruluyor...' ;;
    m174) I18N_TPL='Homebrew üzerinden python3 kurulsun mu?' ;;
    m175) I18N_TPL='ASCII olmayan alan adını punycode biçimine dönüştürmek için gereklidir.' ;;
    m176) I18N_TPL='Homebrew üzerinden python3 kuruluyor' ;;
    m177) I18N_TPL='python3 kuruldu' ;;
    m178) I18N_TPL='Homebrew üzerinden python3 kurulamadı' ;;
    m179) I18N_TPL='Alan adı otomatik olarak punycode biçimine dönüştürülemedi.' ;;
    m180) I18N_TPL='DNS sorguları için punycode alan adı' ;;
    m181) I18N_TPL='Örneğin xn--... Özgün alan adını korumak için Enter tuşuna basın.' ;;
    m182) I18N_TPL='Elle belirtilen sorgu alan adı kullanılıyor: %s' ;;
    m183) I18N_TPL='1/12 DNS ayarları toplanıyor (scutil)' ;;
    m184) I18N_TPL='Tek anlık görüntü alınıyor: scutil --dns' ;;
    m185) I18N_TPL='Sistem proxy'\''leri okunuyor: scutil --proxy' ;;
    m186) I18N_TPL='Temel çözümleyici bilgileri kaydediliyor (nameserver_count)' ;;
    m187) I18N_TPL='>> scutil --dns (DNS ayarları)' ;;
    m188) I18N_TPL='\n>> scutil --proxy (proxy)' ;;
    m189) I18N_TPL='2/12 PF: durum/anchor'\''lar/kurallar' ;;
    m190) I18N_TPL='pfctl okunuyor: info / anchors / rules' ;;
    m191) I18N_TPL='Tüm anchor'\''lar taranıyor (com.apple/* dahil): route-to/rdr/divert aranıyor' ;;
    m192) I18N_TPL='PF'\''nin etkin olup olmadığı kaydediliyor' ;;
    m193) I18N_TPL='\n>> PF: durum, anchor'\''lar, kurallar' ;;
    m194) I18N_TPL='\n>> PF_ANCHOR_RULES (anchor başına nat/rdr + filter)' ;;
    m195) I18N_TPL='3/12 VPN/Proxy ağ uzantıları' ;;
    m196) I18N_TPL='neagent kontrol ediliyor (mevcutsa)' ;;
    m197) I18N_TPL='systemextensionsctl list okunuyor' ;;
    m198) I18N_TPL='\n>> VPN/Proxy ağ uzantıları' ;;
    m199) I18N_TPL='neagent bulunamadı, atlanıyor' ;;
    m200) I18N_TPL='\n>> systemextensionsctl list' ;;
    m201) I18N_TPL='4/12 VPN/Proxy/PF süreçleri' ;;
    m202) I18N_TPL='pgrep ile VPN/Proxy/Filter/DPI-bypass süreçleri aranıyor' ;;
    m203) I18N_TPL='\n>> VPN/Proxy/PF SÜREÇLERİ' ;;
    m204) I18N_TPL='5/12 Başlatma servisleri' ;;
    m205) I18N_TPL='launchctl (user + system) ve VPN/Proxy/DPI-bypass plist servisleri kontrol ediliyor' ;;
    m206) I18N_TPL='\n>> Başlatma servisleri (launchd) VPN/Proxy' ;;
    m207) I18N_TPL='\n>> Başlatma servisleri (launchd, sistem alanı)' ;;
    m208) I18N_TPL='\n>> başlatma servisi plist dosyaları' ;;
    m209) I18N_TPL='6/12 DNS trafiği ve PF engellemeleri' ;;
    m210) I18N_TPL='Kısa DNS/mDNS/LLMNR yakalaması: tcpdump' ;;
    m211) I18N_TPL='Son bir saatteki PF engelleme olayları aranıyor' ;;
    m212) I18N_TPL='\n>> DNS trafiği (30 paket)' ;;
    m213) I18N_TPL='\n>> PF engellemeleri (1s)' ;;
    m214) I18N_TPL='Son bir saatte PF engelleme olayı bulunamadı' ;;
    m215) I18N_TPL='7/12 Uygulama yapılandırmaları' ;;
    m216) I18N_TPL='~/Library içindeki klasör adlarına göre VPN/proxy yapılandırmaları aranıyor (dosya içerikleri okunmaz).' ;;
    m217) I18N_TPL='Bazı klasörlere erişilemezse betik erişim vermenizi önerecektir (macOS kendisi de sorabilir); bu izin olmadan bu adım eksik kalacaktır.' ;;
    m218) I18N_TPL='Tipik VPN/Proxy uygulama yapılandırma yolları taranıyor' ;;
    m219) I18N_TPL='DPI atlatma araçları aranıyor (ZapretMac, zapret, SpoofDPI, ByeDPI)' ;;
    m220) I18N_TPL='\n>> Uygulama yapılandırmaları' ;;
    m221) I18N_TPL='8/12 Yerel port dinleyicileri' ;;
    m222) I18N_TPL='/dev/pf tutan süreçler kontrol ediliyor' ;;
    m223) I18N_TPL='DNS/Proxy portlarındaki TCP LISTEN ve UDP soketleri kontrol ediliyor' ;;
    m224) I18N_TPL='\n>> /dev/pf kullanıcıları' ;;
    m225) I18N_TPL='\n>> Proxy/DNS TCP portları (LISTEN)' ;;
    m226) I18N_TPL='\n>> DNS UDP soketleri' ;;
    m227) I18N_TPL='9/12 Ağ servisleri ve proxy'\''ler' ;;
    m228) I18N_TPL='Ağ servisleri taranıyor' ;;
    m229) I18N_TPL='Her servis için DNS/proxy/PAC/bypass okunuyor' ;;
    m230) I18N_TPL='\n>> Ağ servisleri' ;;
    m231) I18N_TPL='\n--- Servis: %s ---' ;;
    m232) I18N_TPL='10/12 DNS çözümleyici ve ağ uzantısı günlükleri' ;;
    m233) I18N_TPL='Filtrelenmiş mDNSResponder günlükleri (query/fail/timeout)' ;;
    m234) I18N_TPL='Filtrelenmiş NetworkExtension günlükleri (dns/proxy/tunnel/fail)' ;;
    m235) I18N_TPL='\n>> mDNSResponder günlükleri (3dk)' ;;
    m236) I18N_TPL='\n>> Ağ uzantısı günlükleri (3dk)' ;;
    m237) I18N_TPL='11/12 DNS erişilebilirlik kontrolü' ;;
    m238) I18N_TPL='scutil/networksetup/resolv.conf kaynaklarından DNS sunucuları toplanıyor' ;;
    m239) I18N_TPL='Varsayılan rota ve utun envanteri okunuyor (RFC198.18 işareti)' ;;
    m240) I18N_TPL='Yönlendirme tablosu okunuyor: netstat -rn' ;;
    m241) I18N_TPL='Alan adı DNS sunucuları ve sistem çözümleyicisi (A) üzerinden kontrol ediliyor' ;;
    m242) I18N_TPL='\n>> DNS erişilebilirliği (%s)' ;;
    m243) I18N_TPL='yok' ;;
    m244) I18N_TPL='Bulunan DNS sunucuları: %s' ;;
    m245) I18N_TPL='\n>> Yönlendirme (netstat -rn)' ;;
    m246) I18N_TPL='note=varsayılandaki utun yalnızca genel/IPv6 ağırlıklı netstat görünümünde görüldü; bu macOS için normal olabilir' ;;
    m247) I18N_TPL='\n>> INTERFACE_IP_ADDRESSES (etkin IPv4/IPv6)' ;;
    m248) I18N_TPL='Varsayılan arayüz %s bir link-local adresine sahip (%s): DHCP bir IP atamadı' ;;
    m249) I18N_TPL='\n>> UTUN arayüzleri (envanter)' ;;
    m250) I18N_TPL='%s üzerinden varsayılan rota, tünel adresi %s (198.18/15)' ;;
    m251) I18N_TPL='\n>> Wi-Fi elle DNS/proxy' ;;
    m252) I18N_TPL='Wi-Fi DNS: elle ayarlanmamış (DHCP/Otomatik)' ;;
    m253) I18N_TPL='Wi-Fi DNS: elle ayarlanmış -> %s' ;;
    m254) I18N_TPL='bilinmiyor' ;;
    m255) I18N_TPL='Wi-Fi HTTP proxy: %s' ;;
    m256) I18N_TPL='Wi-Fi HTTPS proxy: %s' ;;
    m257) I18N_TPL='Wi-Fi PAC: %s' ;;
    m258) I18N_TPL='OK %s [A] status=%s answers=%s ips=%s' ;;
    m259) I18N_TPL='FAIL %s [A] reason=%s answers=%s' ;;
    m260) I18N_TPL='OK sistem çözümleyicisi [A] status=%s answers=%s ips=%s' ;;
    m261) I18N_TPL='FAIL sistem çözümleyicisi [A] reason=%s answers=%s' ;;
    m262) I18N_TPL='Sistem çözümleyicisi %s (A) alan adını çözemiyor' ;;
    m263) I18N_TPL='FAIL %s [A] reason=%s' ;;
    m264) I18N_TPL='OK %s [A]' ;;
    m265) I18N_TPL='FAIL sistem çözümleyicisi [A]' ;;
    m266) I18N_TPL='Sistem çözümleyicisi %s (nslookup) alan adını çözemiyor' ;;
    m267) I18N_TPL='OK sistem çözümleyicisi [A]' ;;
    m268) I18N_TPL='dig/nslookup bulunamadı, DNS kontrolü atlanıyor' ;;
    m269) I18N_TPL='12/12 Sezgisel analiz, kapsamlı sorgu ve nihai sınıflandırma' ;;
    m270) I18N_TPL='Neden sezgileri uygulanıyor (proxy/pf/hosts/resolver/utun)' ;;
    m271) I18N_TPL='SCUTIL_SCOPED_NS_PROBE: alan adı kapsamlı nameserver'\''lar üzerinden kontrol ediliyor' ;;
    m272) I18N_TPL='Tünel çakışması: sistem proxy'\''si ve VPN rotaları, utun sahipleri, proxy üzerinden tarayıcı yolu' ;;
    m273) I18N_TPL='DNS_ONLY_RESULT, E2E_RESULT, PRIMARY_CLASSIFICATION ve EVIDENCE_MATRIX oluşturuluyor' ;;
    m274) I18N_TPL='scutil --dns içinde DNS sunucusu bulunamadı' ;;
    m275) I18N_TPL='PF etkin ve block/drop kuralları var: DNS filtrelemesi mümkün' ;;
    m276) I18N_TPL='Yerel süreçler 53 numaralı portu dinliyor ve sistem DNS'\''i bunlara yönlendirilmiş: %s' ;;
    m277) I18N_TPL='53 numaralı port %starafından tutuluyor ancak sistem DNS'\''i buraya yönlendirilmemiş: bu durum ad çözümlemesini etkilemez (genellikle lima/docker port yönlendirmesi)' ;;
    m278) I18N_TPL='/etc/resolver içinde özel çözümleyici dosyaları mevcut' ;;
    m279) I18N_TPL='\n>> /etc/resolver (dosyalar)' ;;
    m280) I18N_TPL='%s için özel bir /etc/resolver kapsamı geçerli' ;;
    m281) I18N_TPL='/etc/hosts içinde özel kayıtlar mevcut' ;;
    m282) I18N_TPL='%s alan adı /etc/hosts içinde bulundu' ;;
    m283) I18N_TPL='VPN/filtreleme ağ uzantıları etkin: DNS filtrelemesi mümkün' ;;
    m284) I18N_TPL='Etkin utun arayüzleri (UP+RUNNING+inet): %s' ;;
    m285) I18N_TPL='utun üzerinden varsayılan rota (IPv4 netstat -f inet): %s' ;;
    m286) I18N_TPL='utun üzerinden varsayılan rota (route get): %s' ;;
    m287) I18N_TPL='\n>> DNS sorunlarının olası nedenleri' ;;
    m288) I18N_TPL='Sezgisel analizle belirgin bir neden bulunamadı' ;;
    m289) I18N_TPL='\n>> RAPOR EKSİK: kontrol sınırlamaları' ;;
    m290) I18N_TPL='\n>> Bilginize (sorun değil)' ;;
    m291) I18N_TPL='Kontrol sonucu' ;;
    m292) I18N_TPL='Doğrudan (ping, host, curl, proxy'\''siz uygulamalar): ana bilgisayar açılıyor' ;;
    m293) I18N_TPL='Doğrudan (ping, host, curl, proxy'\''siz uygulamalar): ana bilgisayar açılmıyor' ;;
    m294) I18N_TPL='%s sistem proxy'\''si üzerinden (tarayıcılar): ana bilgisayar açılıyor' ;;
    m295) I18N_TPL='%s sistem proxy'\''si üzerinden (tarayıcılar): ana bilgisayar açılmıyor' ;;
    m296) I18N_TPL='Sezgisel analizle belirgin bir DNS sorunu bulunamadı.' ;;
    m297) I18N_TPL='Olası sorunlar' ;;
    m298) I18N_TPL='Bilginize (sorun değil)' ;;
    m299) I18N_TPL='Rapor eksik: bazı kontroller yapılmadı' ;;
    m300) I18N_TPL='Rapor' ;;
    m301) I18N_TPL='Kaydedildi: %s%s%s' ;;
    m302) I18N_TPL='Disk erişimi' ;;
    m303) I18N_TPL='%s için Tam Disk Erişimi yalnızca betik çalışırken gerekliydi.' ;;
    m304) I18N_TPL='Kapatabilirsiniz: Sistem Ayarları > Gizlilik ve Güvenlik > Tam Disk Erişimi > %s seçeneğini kapatın.' ;;
    *) I18N_TPL="" ;;
  esac
}
# shellcheck disable=SC2088
i18n_es() {
  case "$1" in
    m001) I18N_TPL='Argumento desconocido: %s (consulta --help)' ;;
    m002) I18N_TPL='Error en la comprobación de integridad. Abortando (--verify-integrity).' ;;
    m003) I18N_TPL='Comprobación de integridad superada (checksums.txt).' ;;
    m004) I18N_TPL='No se encontró scripts/integrity-lib.sh junto al script: --verify-integrity no está disponible en este modo de ejecución (por ejemplo, con curl | bash).' ;;
    m005) I18N_TPL='Se requieren permisos de administrador' ;;
    m006) I18N_TPL='Ahora se te pedirá la contraseña local de tu cuenta de macOS (la que usas para iniciar sesión).' ;;
    m007) I18N_TPL='Los caracteres no se muestran mientras escribes, es normal. Pulsa Intro al terminar.' ;;
    m008) I18N_TPL='Contraseña de la cuenta de Mac: ' ;;
    m009) I18N_TPL='No se pudo obtener una sesión de sudo por adelantado. Es posible que se vuelva a pedir la contraseña durante el diagnóstico.' ;;
    m010) I18N_TPL='sí (auto, --yes)' ;;
    m011) I18N_TPL='Por favor, responde y o n.' ;;
    m012) I18N_TPL='El servidor DNS %s no resuelve %s (A): %s' ;;
    m013) I18N_TPL='%s se resuelve solo a través de la VPN (utun); otros servidores DNS no lo conocen: es lo esperado para split-DNS: %s' ;;
    m014) I18N_TPL='Los servidores DNS no conocen %s (NXDOMAIN/NODATA), pero el resolvedor del sistema lo resuelve: es lo esperado para split-DNS: %s' ;;
    m015) I18N_TPL='padre' ;;
    m016) I18N_TPL='desactiva la recepción de servidores DNS de esta VPN en su perfil (OpenVPN: pull-filter ignore "dhcp-option DNS"), o pide a su administrador que envíe DNS solo para sus propios dominios' ;;
    m017) I18N_TPL='elimina la línea DNS = de la sección [Interface] del túnel' ;;
    m018) I18N_TPL='tailscale set --accept-dns=false' ;;
    m019) I18N_TPL='desactiva la interceptación de DNS / fake-ip en el cliente o añade una regla DNS direct para el dominio' ;;
    m020) I18N_TPL='añade una regla direct para el dominio y las redes privadas (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) en el enrutamiento del cliente' ;;
    m021) I18N_TPL='excluye esta red del túnel (split tunneling) o deja de enviar todo el tráfico a través de él' ;;
    m022) I18N_TPL='configura split tunneling / split DNS en él solo para sus propias redes' ;;
    m023) I18N_TPL=' (el resolvedor se atribuye a este túnel de forma indirecta: es el único túnel VPN sin DNS propio)' ;;
    m024) I18N_TPL='proxy del sistema' ;;
    m025) I18N_TPL='el túnel necesario' ;;
    m026) I18N_TPL='el túnel necesario' ;;
    m027) I18N_TPL='Superposición de túneles (DNS): el resolvedor del sistema consulta primero a %s de %s%s (orden %s), y este no conoce %s. El DNS de %s sí lo conoce, pero no se llega a consultarlo. Mantener: %s. %s: desconéctalo mientras trabajas con %s, o %s.' ;;
    m028) I18N_TPL='desconocido (lsof no mostró sockets utun_control)' ;;
    m029) I18N_TPL='proxy remoto' ;;
    m030) I18N_TPL='desconocido (no se encontró ningún proceso escuchando en el puerto)' ;;
    m031) I18N_TPL='Superposición de túneles: %s es resuelto por el DNS del túnel %s%s, pero el tráfico hacia %s va a otro túnel %s%s. Desconecta uno de los clientes o excluye esta red del segundo túnel (split tunneling).' ;;
    m032) I18N_TPL='%s es resuelto por el DNS de la VPN (%s), pero no hay ruta VPN hacia %s: el tráfico sale por %s fuera del túnel' ;;
    m033) I18N_TPL='servicio' ;;
    m034) I18N_TPL='La configuración automática de proxy (PAC) está activada: %s. La ruta del navegador depende del script PAC; este script no lo evalúa. Comprueba manualmente si %s va como DIRECT en él.' ;;
    m035) I18N_TPL='El proxy del sistema %s (%s) está activado, pero %s está en sus excepciones: los navegadores van directamente' ;;
    m036) I18N_TPL='Los navegadores acceden a %s a través del proxy del sistema %s (%s): esta ruta funciona' ;;
    m037) I18N_TPL='Superposición de túneles: %s (%s) solo es accesible a través del túnel %s%s, pero los navegadores envían las peticiones al proxy del sistema %s (%s), que las desvía fuera de este túnel. Directamente (ping/host/curl) el host abre, a través del proxy no (%s). Solución: en el cliente proxy añade una regla direct para el dominio %s (una regla por dominio, no solo por IP), o añádelo a las excepciones del proxy: %s (el cliente puede sobrescribirlo al reconectar), o desactiva el proxy del sistema de ese cliente mientras trabajas con la VPN.' ;;
    m038) I18N_TPL='El proxy del sistema %s (%s) no deja pasar https://%s (%s), mientras que directamente el host funciona: los navegadores no lo abrirán. Añade el dominio a las excepciones del proxy o crea una regla direct en el cliente: %s' ;;
    m039) I18N_TPL='El proxy del sistema está activado: %s (%s); a través del proxy: %s' ;;
    m040) I18N_TPL='PRUEBA SUPERADA PARCIALMENTE: el host es accesible directamente (ping/host/curl), pero no a través del proxy del sistema %s que usan los navegadores' ;;
    m041) I18N_TPL='Las herramientas DNS devolvieron NXDOMAIN, pero la resolución e2e tuvo éxito: posible discrepancia de IDN/resolvedor (query=%s)' ;;
    m042) I18N_TPL='PRUEBA SUPERADA: el host es accesible, TLS y HTTP están bien' ;;
    m043) I18N_TPL='PRUEBA SUPERADA PARCIALMENTE: el host es accesible, pero el certificado TLS no superó la comprobación de confianza' ;;
    m044) I18N_TPL='PRUEBA FALLIDA: hay problemas de accesibilidad, resolución o TLS' ;;
    m045) I18N_TPL='SpoofDPI (proxy HTTP local)' ;;
    m046) I18N_TPL='brew services stop spoofdpi (y desactiva el proxy del sistema en 127.0.0.1)' ;;
    m047) I18N_TPL='ByeDPI (ciadpi, proxy SOCKS local)' ;;
    m048) I18N_TPL='detén ciadpi/ByeDPI y elimina el proxy SOCKS de los ajustes de red' ;;
    m049) I18N_TPL='Si denegaste el aviso anteriormente, macOS no volverá a preguntar. Si no apareció ningún aviso, la carpeta está protegida por el sistema. En ambos casos: Ajustes del Sistema → Privacidad y seguridad → Acceso total al disco → activa %s y vuelve a ejecutar el script (para restablecer decisiones anteriores: tccutil reset All%s)' ;;
    m050) I18N_TPL='denegado: ... y %s más' ;;
    m051) I18N_TPL='%s; ... (%s en total)' ;;
    m052) I18N_TPL='Paso 7/12 (configuraciones de apps): macOS denegó el acceso a las carpetas: %s. No se buscaron configuraciones de VPN/proxy en ellas. %s' ;;
    m053) I18N_TPL='La búsqueda de configuraciones está incompleta; esto queda registrado en el informe.' ;;
    m054) I18N_TPL='macOS denegó el acceso a las carpetas (%s):' ;;
    m055) I18N_TPL='  ... y %s más (consulta el informe)' ;;
    m056) I18N_TPL='macOS no muestra ningún aviso para estas carpetas: el acceso se concede manualmente en «Acceso total al disco» para %s.' ;;
    m057) I18N_TPL='¿Abrir Ajustes del Sistema y conceder acceso ahora?' ;;
    m058) I18N_TPL='1. En la ventana que se abrió, activa %s (si no aparece en la lista: '\''+'\'' > Aplicaciones > Utilidades > %s).' ;;
    m059) I18N_TPL='2. Si macOS ofrece salir de %s, elige «Más tarde», de lo contrario el diagnóstico se interrumpirá.' ;;
    m060) I18N_TPL='3. Vuelve aquí y pulsa Intro.' ;;
    m061) I18N_TPL='Pulsa Intro cuando hayas concedido el acceso (o para continuar sin él)... ' ;;
    m062) I18N_TPL='Acceso concedido, la búsqueda de configuraciones se completó en su totalidad.' ;;
    m063) I18N_TPL='El acceso aún no está activo. El permiso se aplica tras reiniciar %s: reinícialo y vuelve a ejecutar el script.' ;;
    m064) I18N_TPL='El informe está seleccionado en Finder: puedes arrastrarlo a un chat o a un correo electrónico.' ;;
    m065) I18N_TPL=', PF: %s %s en anchor %s' ;;
    m066) I18N_TPL='El bypass de DPI %s está activo (indicios: %s%s): intercepta el tráfico saliente y puede enviarlo fuera del túnel VPN. Detenlo: %s' ;;
    m067) I18N_TPL='El bypass de DPI %s está instalado (indicios: %s), pero no está activo ahora. Si aparecen problemas tras iniciarlo, detenlo: %s' ;;
    m068) I18N_TPL='%s %s en anchor %s' ;;
    m069) I18N_TPL='PF redirige el tráfico saliente (%s): los paquetes pueden eludir la VPN / tabla de enrutamiento' ;;
    m070) I18N_TPL='Los resolvedores externos independientes no conocen %s mientras que el resolvedor del sistema devuelve solo direcciones privadas (%s): es un dominio interno, por lo que un fallo desde el exterior es lo esperado' ;;
    m071) I18N_TPL='tcpdump: sin tráfico DNS/mDNS/LLMNR (o límite de tiempo de %ss)' ;;
    m072) I18N_TPL='no se encontró ningún nameserver en scutil' ;;
    m073) I18N_TPL='el resolvedor del sistema no responde' ;;
    m074) I18N_TPL='ningún servidor DNS responde' ;;
    m075) I18N_TPL='se aplica un ámbito de /etc/resolver al dominio' ;;
    m076) I18N_TPL='el dominio está presente en /etc/hosts' ;;
    m077) I18N_TPL='contraevidencia: el resolvedor del sistema tuvo éxito' ;;
    m078) I18N_TPL='ruta predeterminada a través de utun' ;;
    m079) I18N_TPL='se encontró un utun con dirección en 198.18/15' ;;
    m080) I18N_TPL='hay interfaces utun activas' ;;
    m081) I18N_TPL='los servidores DNS responden directamente pero el resolvedor del sistema falla' ;;
    m082) I18N_TPL='un proceso local escucha en el puerto DNS 53' ;;
    m083) I18N_TPL='el proxy del sistema está activado' ;;
    m084) I18N_TPL='hay extensiones de red VPN/filtrado activas' ;;
    m085) I18N_TPL='el interceptor local coincide con el fallo del resolvedor' ;;
    m086) I18N_TPL='PF está activado' ;;
    m087) I18N_TPL='existen reglas PF block/drop' ;;
    m088) I18N_TPL='eventos de bloqueo de PF en la última hora' ;;
    m089) I18N_TPL='el/los resolvedor(es) devuelven una IP privada/reservada en lugar del consenso público (%s)' ;;
    m090) I18N_TPL='algunos resolvedores responden con una IP diferente a la mayoría (%s)' ;;
    m091) I18N_TPL='la discrepancia de respuestas se limita a las rutas VPN/utun' ;;
    m092) I18N_TPL='discrepancia de respuestas fuera de la VPN: probablemente la red local/ISP, no la VPN' ;;
    m093) I18N_TPL='los resolvedores externos independientes (ajenos a la configuración del sistema) tampoco resuelven el dominio' ;;
    m094) I18N_TPL='el DNS por UDP:53 hacia resolvedores externos falla, pero DoH (443) funciona: parece un bloqueo selectivo del puerto DNS' ;;
    m095) I18N_TPL='los resolvedores independientes responden con normalidad pero el resolvedor del sistema no: el problema es local' ;;
    m096) I18N_TPL='desconocido' ;;
    m097) I18N_TPL='bypass de DPI activo: %s' ;;
    m098) I18N_TPL='en anchor' ;;
    m099) I18N_TPL='PF redirige el tráfico saliente: %s' ;;
    m100) I18N_TPL='DNS resuelve el dominio pero no se puede establecer la conexión TCP' ;;
    m101) I18N_TPL='la dirección de destino es privada (%s): el recurso está detrás de la VPN, mientras que el tráfico interceptado sale por la puerta de enlace de la interfaz física' ;;
    m102) I18N_TPL='el proxy del sistema %s (%s) toma el tráfico de los navegadores, mientras que la dirección de destino se enruta hacia el túnel %s' ;;
    m103) I18N_TPL='directamente el host abre, a través del proxy del sistema no (%s)' ;;
    m104) I18N_TPL='el nombre es resuelto por el DNS del túnel %s, pero el tráfico hacia la dirección sale por %s' ;;
    m105) I18N_TPL='el DNS de otro túnel (%s) está primero en el orden de resolvedores y no conoce el dominio, mientras que el DNS del túnel necesario sí lo conoce' ;;
    m106) I18N_TPL='rutas idénticas en varias interfaces incluyendo utun' ;;
    m107) I18N_TPL='%s túneles/proxies están activos al mismo tiempo' ;;
    m108) I18N_TPL='Problema a nivel de configuración DNS/resolvedor' ;;
    m109) I18N_TPL='El nombre puede fallar al resolverse incluso sin bloqueos explícitos de red' ;;
    m110) I18N_TPL='Problema de enrutamiento DNS a través de VPN/utun' ;;
    m111) I18N_TPL='Las consultas DNS pueden salir por una interfaz inesperada' ;;
    m112) I18N_TPL='Interceptación/modificación local del tráfico DNS' ;;
    m113) I18N_TPL='Un agente local puede alterar el comportamiento de DNS/proxy' ;;
    m114) I18N_TPL='Las políticas de filtrado (PF/firewall) afectan al DNS' ;;
    m115) I18N_TPL='Las consultas DNS pueden estar bloqueadas por reglas del sistema operativo' ;;
    m116) I18N_TPL='sudo pfctl -a '\''<anchor>'\'' -sr y detén el software que cargó el anchor' ;;
    m117) I18N_TPL='Un bypass de DPI (zapret y similares) intercepta el tráfico y lo envía fuera de la VPN / tabla de enrutamiento' ;;
    m118) I18N_TPL='TCP 80/443 hacia recursos detrás de la VPN (y algunos externos) se queda colgado hasta agotar el tiempo de espera aunque el DNS esté bien' ;;
    m119) I18N_TPL='%s; luego repite la prueba' ;;
    m120) I18N_TPL='mantén solo un cliente conectado' ;;
    m121) I18N_TPL='Superposición de túneles: dos clientes VPN/proxy compiten por el mismo tráfico' ;;
    m122) I18N_TPL='ping/host funcionan, pero el sitio no abre en el navegador (o viceversa)' ;;
    m123) I18N_TPL='mantener: %s; solución: %s' ;;
    m124) I18N_TPL='El problema está fuera de esta máquina: el dominio está filtrado/inaccesible desde el exterior, no solo por la configuración local de VPN/DNS' ;;
    m125) I18N_TPL='Los ajustes locales pueden ser irrelevantes: el problema está del lado de la red/ISP/dominio' ;;
    m126) I18N_TPL='comprueba el dominio desde otro dispositivo/red; manualmente: curl -H '\''accept: application/dns-json'\'' '\''https://cloudflare-dns.com/dns-query?name=<domain>&type=A'\''' ;;
    m127) I18N_TPL='La IP externa difiere entre los servicios rusos (%s) y globales (%s): el split routing / VPN está activo' ;;
    m128) I18N_TPL='La IP externa a través del proxy del sistema %s (%s) difiere de la directa (%s): los navegadores salen con otra dirección' ;;
    m129) I18N_TPL='Direcciones IP del dispositivo' ;;
    m130) I18N_TPL=' (ruta predeterminada)' ;;
    m131) I18N_TPL=' (túnel)' ;;
    m132) I18N_TPL='Local' ;;
    m133) I18N_TPL='IPs de interfaces locales: no detectadas' ;;
    m134) I18N_TPL='IP externa: omitida (--no-external-dns o curl no disponible)' ;;
    m135) I18N_TPL='Externa (directa, RU y global): %s' ;;
    m136) I18N_TPL='Externa (directa, RU / global): %s / %s (difieren — split routing)' ;;
    m137) I18N_TPL='Externa (directa, RU / global): %s / %s' ;;
    m138) I18N_TPL='Externa (directa): no disponible ni en servicios rusos ni en globales' ;;
    m139) I18N_TPL='Externa (vía proxy %s): %s' ;;
    m140) I18N_TPL='Externa (vía proxy %s, RU / global): %s / %s' ;;
    m141) I18N_TPL='Túneles y proxies para %s' ;;
    m142) I18N_TPL='su DNS se consulta primero y no conoce el dominio' ;;
    m143) I18N_TPL='toma el tráfico hacia la dirección' ;;
    m144) I18N_TPL='los navegadores le envían peticiones y las desvía fuera de la VPN' ;;
    m145) I18N_TPL='mantener' ;;
    m146) I18N_TPL='entra en conflicto' ;;
    m147) I18N_TPL='no afecta a este dominio' ;;
    m148) I18N_TPL='Datos recopilados para el informe de diagnóstico' ;;
    m149) I18N_TPL='Ajustes de red: DNS, proxies del sistema, tabla de enrutamiento y reglas del firewall PF' ;;
    m150) I18N_TPL='Direcciones IP del dispositivo: IPs de interfaces locales (IPv4/IPv6, puerta de enlace, DHCP) e IPs públicas externas mediante servicios rusos y globales' ;;
    m151) I18N_TPL='Apps VPN/proxy: procesos en ejecución, servicios de inicio y nombres de carpetas de configuración (no se lee el contenido de los archivos)' ;;
    m152) I18N_TPL='Diagnóstico: registros filtrados de DNS/NetworkExtension y una breve captura de paquetes DNS' ;;
    m153) I18N_TPL='El informe se guarda solo localmente (%s) y nunca se sube de forma automática. Ten en cuenta que contiene tus direcciones IP antes de compartirlo.' ;;
    m154) I18N_TPL='¿Aceptas recopilar estos datos y crear el informe?' ;;
    m155) I18N_TPL='Cancelado: no se creó ningún archivo de informe.' ;;
    m156) I18N_TPL='--domain no válido: se requiere el formato name.zone' ;;
    m157) I18N_TPL='Diagnóstico de DNS / VPN / Proxy para macOS' ;;
    m158) I18N_TPL='Usuario: %s' ;;
    m159) I18N_TPL='Host: %s   Versión del script: %s' ;;
    m160) I18N_TPL='>> Diagnóstico completo de DNS+VPN/Proxy (%s)' ;;
    m161) I18N_TPL='Dominio a comprobar' ;;
    m162) I18N_TPL='Letras latinas o cirílicas, en formato name.zone (por ejemplo example.com).' ;;
    m163) I18N_TPL='No hay terminal para introducir el dominio. Pásalo con --domain=<host>.' ;;
    m164) I18N_TPL='No se introdujo ningún dominio. Inténtalo de nuevo.' ;;
    m165) I18N_TPL='Dominio no válido: se requiere el formato name.zone (no se permite un solo punto sin etiquetas).' ;;
    m166) I18N_TPL='Dominio no ASCII (IDN)' ;;
    m167) I18N_TPL='Punycode para consultas DNS: %s → %s' ;;
    m168) I18N_TPL='Se necesita python3, pero /usr/bin/python3 no está disponible sin Command Line Tools.' ;;
    m169) I18N_TPL='Pasando a instalar Homebrew + python3.' ;;
    m170) I18N_TPL='Se necesita python3 para un dominio no ASCII, pero no se encontró.' ;;
    m171) I18N_TPL='¿Instalar Homebrew y python3?' ;;
    m172) I18N_TPL='Un dominio no ASCII necesita python3 (convierte el dominio a punycode), y Homebrew no está instalado en este Mac.\nLa instalación es automática y puede tardar unos minutos.' ;;
    m173) I18N_TPL='Instalando Homebrew...' ;;
    m174) I18N_TPL='¿Instalar python3 mediante Homebrew?' ;;
    m175) I18N_TPL='Necesario para convertir un dominio no ASCII a punycode.' ;;
    m176) I18N_TPL='Instalando python3 mediante Homebrew' ;;
    m177) I18N_TPL='python3 instalado' ;;
    m178) I18N_TPL='No se pudo instalar python3 mediante Homebrew' ;;
    m179) I18N_TPL='No se pudo convertir el dominio a punycode automáticamente.' ;;
    m180) I18N_TPL='Dominio punycode para consultas DNS' ;;
    m181) I18N_TPL='Por ejemplo xn--... Pulsa Intro para mantener el dominio original.' ;;
    m182) I18N_TPL='Usando el dominio de consulta especificado manualmente: %s' ;;
    m183) I18N_TPL='1/12 Recopilando ajustes de DNS (scutil)' ;;
    m184) I18N_TPL='Tomando una instantánea única: scutil --dns' ;;
    m185) I18N_TPL='Leyendo proxies del sistema: scutil --proxy' ;;
    m186) I18N_TPL='Registrando datos básicos del resolvedor (nameserver_count)' ;;
    m187) I18N_TPL='>> scutil --dns (ajustes de DNS)' ;;
    m188) I18N_TPL='\n>> scutil --proxy (proxy)' ;;
    m189) I18N_TPL='2/12 PF: estado/anchors/reglas' ;;
    m190) I18N_TPL='Leyendo pfctl: info / anchors / rules' ;;
    m191) I18N_TPL='Recorriendo todos los anchors (incluyendo com.apple/*): buscando route-to/rdr/divert' ;;
    m192) I18N_TPL='Registrando si PF está activado' ;;
    m193) I18N_TPL='\n>> PF: estado, anchors, reglas' ;;
    m194) I18N_TPL='\n>> PF_ANCHOR_RULES (nat/rdr + filter por anchor)' ;;
    m195) I18N_TPL='3/12 Extensiones de red VPN/Proxy' ;;
    m196) I18N_TPL='Comprobando neagent (si está disponible)' ;;
    m197) I18N_TPL='Leyendo systemextensionsctl list' ;;
    m198) I18N_TPL='\n>> Extensiones de red VPN/Proxy' ;;
    m199) I18N_TPL='neagent no encontrado, omitiendo' ;;
    m200) I18N_TPL='\n>> systemextensionsctl list' ;;
    m201) I18N_TPL='4/12 Procesos VPN/Proxy/PF' ;;
    m202) I18N_TPL='Buscando procesos VPN/Proxy/Filter/bypass de DPI mediante pgrep' ;;
    m203) I18N_TPL='\n>> PROCESOS VPN/Proxy/PF' ;;
    m204) I18N_TPL='5/12 Servicios de inicio' ;;
    m205) I18N_TPL='Comprobando launchctl (usuario + sistema) y servicios plist de VPN/Proxy/bypass de DPI' ;;
    m206) I18N_TPL='\n>> Servicios de inicio (launchd) VPN/Proxy' ;;
    m207) I18N_TPL='\n>> Servicios de inicio (launchd, dominio system)' ;;
    m208) I18N_TPL='\n>> plists de servicios de inicio' ;;
    m209) I18N_TPL='6/12 Tráfico DNS y bloqueos de PF' ;;
    m210) I18N_TPL='Captura breve de DNS/mDNS/LLMNR: tcpdump' ;;
    m211) I18N_TPL='Buscando eventos de bloqueo de PF de la última hora' ;;
    m212) I18N_TPL='\n>> Tráfico DNS (30 paquetes)' ;;
    m213) I18N_TPL='\n>> Bloqueos de PF (1h)' ;;
    m214) I18N_TPL='No se encontraron eventos de bloqueo de PF en la última hora' ;;
    m215) I18N_TPL='7/12 Configuraciones de apps' ;;
    m216) I18N_TPL='Buscando configuraciones de VPN/proxy por nombres de carpetas en ~/Library (no se lee el contenido de los archivos).' ;;
    m217) I18N_TPL='Si algunas carpetas no son accesibles, el script ofrecerá conceder acceso (macOS también puede pedirlo por su cuenta); sin él este paso estará incompleto.' ;;
    m218) I18N_TPL='Escaneando rutas típicas de configuración de apps VPN/Proxy' ;;
    m219) I18N_TPL='Buscando herramientas de bypass de DPI (ZapretMac, zapret, SpoofDPI, ByeDPI)' ;;
    m220) I18N_TPL='\n>> Configuraciones de apps' ;;
    m221) I18N_TPL='8/12 Procesos escuchando en puertos locales' ;;
    m222) I18N_TPL='Comprobando quién mantiene abierto /dev/pf' ;;
    m223) I18N_TPL='Comprobando puertos TCP LISTEN y sockets UDP en puertos DNS/Proxy' ;;
    m224) I18N_TPL='\n>> Usuarios de /dev/pf' ;;
    m225) I18N_TPL='\n>> Puertos TCP Proxy/DNS (LISTEN)' ;;
    m226) I18N_TPL='\n>> Sockets UDP de DNS' ;;
    m227) I18N_TPL='9/12 Servicios de red y proxies' ;;
    m228) I18N_TPL='Recorriendo servicios de red' ;;
    m229) I18N_TPL='Leyendo DNS/proxy/PAC/bypass para cada servicio' ;;
    m230) I18N_TPL='\n>> Servicios de red' ;;
    m231) I18N_TPL='\n--- Servicio: %s ---' ;;
    m232) I18N_TPL='10/12 Registros del resolvedor DNS y extensiones de red' ;;
    m233) I18N_TPL='Registros filtrados de mDNSResponder (query/fail/timeout)' ;;
    m234) I18N_TPL='Registros filtrados de NetworkExtension (dns/proxy/tunnel/fail)' ;;
    m235) I18N_TPL='\n>> Registros de mDNSResponder (3m)' ;;
    m236) I18N_TPL='\n>> Registros de extensiones de red (3m)' ;;
    m237) I18N_TPL='11/12 Comprobación de disponibilidad de DNS' ;;
    m238) I18N_TPL='Recopilando servidores DNS desde scutil/networksetup/resolv.conf' ;;
    m239) I18N_TPL='Leyendo ruta predeterminada e inventario de utun (marcador RFC198.18)' ;;
    m240) I18N_TPL='Leyendo tabla de enrutamiento: netstat -rn' ;;
    m241) I18N_TPL='Comprobando el dominio mediante servidores DNS y el resolvedor del sistema (A)' ;;
    m242) I18N_TPL='\n>> Disponibilidad de DNS (%s)' ;;
    m243) I18N_TPL='ninguno' ;;
    m244) I18N_TPL='Servidores DNS encontrados: %s' ;;
    m245) I18N_TPL='\n>> Enrutamiento (netstat -rn)' ;;
    m246) I18N_TPL='note=utun en la ruta predeterminada visto solo en la vista general/con predominio de IPv6 de netstat; esto puede ser normal en macOS' ;;
    m247) I18N_TPL='\n>> INTERFACE_IP_ADDRESSES (IPv4/IPv6 activas)' ;;
    m248) I18N_TPL='La interfaz predeterminada %s tiene una dirección link-local (%s): DHCP no asignó una IP' ;;
    m249) I18N_TPL='\n>> Interfaces UTUN (inventario)' ;;
    m250) I18N_TPL='Ruta predeterminada vía %s con dirección de túnel %s (198.18/15)' ;;
    m251) I18N_TPL='\n>> DNS/proxy manual de Wi-Fi' ;;
    m252) I18N_TPL='DNS de Wi-Fi: no establecido manualmente (DHCP/Auto)' ;;
    m253) I18N_TPL='DNS de Wi-Fi: establecido manualmente -> %s' ;;
    m254) I18N_TPL='desconocido' ;;
    m255) I18N_TPL='Proxy HTTP de Wi-Fi: %s' ;;
    m256) I18N_TPL='Proxy HTTPS de Wi-Fi: %s' ;;
    m257) I18N_TPL='PAC de Wi-Fi: %s' ;;
    m258) I18N_TPL='OK %s [A] status=%s answers=%s ips=%s' ;;
    m259) I18N_TPL='FALLO %s [A] reason=%s answers=%s' ;;
    m260) I18N_TPL='OK resolvedor del sistema [A] status=%s answers=%s ips=%s' ;;
    m261) I18N_TPL='FALLO resolvedor del sistema [A] reason=%s answers=%s' ;;
    m262) I18N_TPL='El resolvedor del sistema no resuelve %s (A)' ;;
    m263) I18N_TPL='FALLO %s [A] reason=%s' ;;
    m264) I18N_TPL='OK %s [A]' ;;
    m265) I18N_TPL='FALLO resolvedor del sistema [A]' ;;
    m266) I18N_TPL='El resolvedor del sistema no resuelve %s (nslookup)' ;;
    m267) I18N_TPL='OK resolvedor del sistema [A]' ;;
    m268) I18N_TPL='dig/nslookup no encontrados, omitiendo la comprobación de DNS' ;;
    m269) I18N_TPL='12/12 Heurísticas, sondeo por ámbito y clasificación final' ;;
    m270) I18N_TPL='Aplicando heurísticas de causas (proxy/pf/hosts/resolver/utun)' ;;
    m271) I18N_TPL='SCUTIL_SCOPED_NS_PROBE: comprobando el dominio mediante nameservers con ámbito' ;;
    m272) I18N_TPL='Superposición de túneles: proxy del sistema vs rutas VPN, propietarios de utun, ruta del navegador vía proxy' ;;
    m273) I18N_TPL='Generando DNS_ONLY_RESULT, E2E_RESULT, PRIMARY_CLASSIFICATION y EVIDENCE_MATRIX' ;;
    m274) I18N_TPL='No se encontraron servidores DNS en scutil --dns' ;;
    m275) I18N_TPL='PF está activado y tiene reglas block/drop: es posible el filtrado de DNS' ;;
    m276) I18N_TPL='Procesos locales escuchan en el puerto 53 y el DNS del sistema apunta a ellos: %s' ;;
    m277) I18N_TPL='El puerto 53 está ocupado por %spero el DNS del sistema no apunta a él: esto no afecta a la resolución de nombres (normalmente reenvío de puertos de lima/docker)' ;;
    m278) I18N_TPL='Existen archivos resolver personalizados en /etc/resolver' ;;
    m279) I18N_TPL='\n>> /etc/resolver (archivos)' ;;
    m280) I18N_TPL='Se aplica un ámbito personalizado de /etc/resolver a %s' ;;
    m281) I18N_TPL='Existen entradas personalizadas en /etc/hosts' ;;
    m282) I18N_TPL='Dominio %s encontrado en /etc/hosts' ;;
    m283) I18N_TPL='Hay extensiones de red VPN/filtrado activas: es posible el filtrado de DNS' ;;
    m284) I18N_TPL='Interfaces utun activas (UP+RUNNING+inet): %s' ;;
    m285) I18N_TPL='Ruta predeterminada vía utun (IPv4 netstat -f inet): %s' ;;
    m286) I18N_TPL='Ruta predeterminada vía utun (route get): %s' ;;
    m287) I18N_TPL='\n>> Posibles causas de problemas de DNS' ;;
    m288) I18N_TPL='No se encontraron causas evidentes mediante las heurísticas' ;;
    m289) I18N_TPL='\n>> INFORME INCOMPLETO: limitaciones de la comprobación' ;;
    m290) I18N_TPL='\n>> Para tu información (no son problemas)' ;;
    m291) I18N_TPL='Resultado de la comprobación' ;;
    m292) I18N_TPL='Directamente (ping, host, curl, apps sin proxy): el host abre' ;;
    m293) I18N_TPL='Directamente (ping, host, curl, apps sin proxy): el host no abre' ;;
    m294) I18N_TPL='A través del proxy del sistema %s (navegadores): el host abre' ;;
    m295) I18N_TPL='A través del proxy del sistema %s (navegadores): el host no abre' ;;
    m296) I18N_TPL='No se encontraron problemas evidentes de DNS mediante las heurísticas.' ;;
    m297) I18N_TPL='Posibles problemas' ;;
    m298) I18N_TPL='Para tu información (no son problemas)' ;;
    m299) I18N_TPL='Informe incompleto: algunas comprobaciones no se realizaron' ;;
    m300) I18N_TPL='Informe' ;;
    m301) I18N_TPL='Guardado en: %s%s%s' ;;
    m302) I18N_TPL='Acceso al disco' ;;
    m303) I18N_TPL='El «Acceso total al disco» para %s solo fue necesario mientras se ejecutaba el script.' ;;
    m304) I18N_TPL='Puedes desactivarlo en: Ajustes del Sistema > Privacidad y seguridad > Acceso total al disco > desactiva %s.' ;;
    *) I18N_TPL="" ;;
  esac
}
# shellcheck disable=SC2088
i18n_de() {
  case "$1" in
    m001) I18N_TPL='Unbekanntes Argument: %s (siehe --help)' ;;
    m002) I18N_TPL='Integritätsprüfung fehlgeschlagen. Abbruch (--verify-integrity).' ;;
    m003) I18N_TPL='Integritätsprüfung bestanden (checksums.txt).' ;;
    m004) I18N_TPL='scripts/integrity-lib.sh wurde neben dem Skript nicht gefunden: --verify-integrity ist in diesem Ausführungsmodus nicht verfügbar (z. B. bei curl | bash).' ;;
    m005) I18N_TPL='Administratorrechte erforderlich' ;;
    m006) I18N_TPL='Sie werden nun nach dem lokalen Passwort Ihres macOS-Benutzerkontos gefragt (dem Passwort, mit dem Sie sich anmelden).' ;;
    m007) I18N_TPL='Zeichen werden bei der Eingabe nicht angezeigt, das ist normal. Drücken Sie anschließend Enter.' ;;
    m008) I18N_TPL='Mac-Kontopasswort: ' ;;
    m009) I18N_TPL='sudo-Sitzung konnte nicht vorab eingerichtet werden. Während der Diagnose werden Sie möglicherweise erneut nach dem Passwort gefragt.' ;;
    m010) I18N_TPL='ja (automatisch, --yes)' ;;
    m011) I18N_TPL='Bitte antworten Sie mit y oder n.' ;;
    m012) I18N_TPL='DNS-Server %s löst %s (A) nicht auf: %s' ;;
    m013) I18N_TPL='%s wird nur über das VPN (utun) aufgelöst; andere DNS-Server kennen sie nicht: erwartbar bei Split-DNS: %s' ;;
    m014) I18N_TPL='DNS-Server kennen %s nicht (NXDOMAIN/NODATA), aber der System-Resolver löst sie auf: erwartbar bei Split-DNS: %s' ;;
    m015) I18N_TPL='Elternprozess' ;;
    m016) I18N_TPL='das Übernehmen von DNS-Servern aus diesem VPN in dessen Profil deaktivieren (OpenVPN: pull-filter ignore "dhcp-option DNS") oder den Administrator bitten, DNS nur für eigene Domains zu pushen' ;;
    m017) I18N_TPL='die Zeile DNS = aus dem Abschnitt [Interface] des Tunnels entfernen' ;;
    m018) I18N_TPL='tailscale set --accept-dns=false' ;;
    m019) I18N_TPL='DNS-Abfangen / fake-ip im Client deaktivieren oder eine Direct-DNS-Regel für die Domain hinzufügen' ;;
    m020) I18N_TPL='eine Direct-Regel für die Domain und die privaten Netze (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) im Client-Routing hinzufügen' ;;
    m021) I18N_TPL='dieses Netz aus dem Tunnel ausschließen (Split Tunneling) oder nicht den gesamten Traffic darüber leiten' ;;
    m022) I18N_TPL='Split Tunneling / Split-DNS darin nur für die eigenen Netze konfigurieren' ;;
    m023) I18N_TPL=' (der Resolver wird diesem Tunnel indirekt zugeordnet: es ist der einzige VPN-Tunnel ohne eigenen DNS)' ;;
    m024) I18N_TPL='System-Proxy' ;;
    m025) I18N_TPL='dem benötigten Tunnel' ;;
    m026) I18N_TPL='der benötigte Tunnel' ;;
    m027) I18N_TPL='Tunnel-Überlagerung (DNS): Der System-Resolver fragt zuerst %s von %s%s (order %s), und dieser kennt %s nicht. Der DNS von %s kennt sie, wird aber nicht erreicht. Behalten: %s. %s: während der Arbeit mit %s trennen oder %s.' ;;
    m028) I18N_TPL='unbekannt (lsof lieferte keine utun_control-Sockets)' ;;
    m029) I18N_TPL='entfernter Proxy' ;;
    m030) I18N_TPL='unbekannt (kein Prozess lauscht auf dem Port)' ;;
    m031) I18N_TPL='Tunnel-Überlagerung: %s wird vom DNS des Tunnels %s%s aufgelöst, aber der Traffic zu %s geht in einen anderen Tunnel %s%s. Trennen Sie einen der Clients oder schließen Sie dieses Netz aus dem zweiten Tunnel aus (Split Tunneling).' ;;
    m032) I18N_TPL='%s wird vom VPN-DNS (%s) aufgelöst, aber es gibt keine VPN-Route zu %s: der Traffic geht über %s am Tunnel vorbei' ;;
    m033) I18N_TPL='Dienst' ;;
    m034) I18N_TPL='Automatische Proxy-Konfiguration (PAC) ist aktiviert: %s. Der Browser-Pfad hängt vom PAC-Skript ab; das Skript wertet es nicht aus. Prüfen Sie manuell, ob %s dort über DIRECT läuft.' ;;
    m035) I18N_TPL='System-Proxy %s (%s) ist aktiviert, aber %s steht in seinen Ausnahmen: Browser verbinden sich direkt' ;;
    m036) I18N_TPL='Browser erreichen %s über den System-Proxy %s (%s): dieser Pfad funktioniert' ;;
    m037) I18N_TPL='Tunnel-Überlagerung: %s (%s) ist nur über den Tunnel %s%s erreichbar, aber Browser senden Anfragen an den System-Proxy %s (%s), der sie an diesem Tunnel vorbeileitet. Direkt (ping/host/curl) ist der Host erreichbar, über den Proxy nicht (%s). Lösung: im Proxy-Client eine Direct-Regel für die Domain %s hinzufügen (Regel nach Domain, nicht nur nach IP), oder sie zu den Proxy-Ausnahmen hinzufügen: %s (der Client kann dies beim erneuten Verbinden überschreiben), oder den System-Proxy dieses Clients während der Arbeit mit dem VPN deaktivieren.' ;;
    m038) I18N_TPL='System-Proxy %s (%s) lässt https://%s (%s) nicht durch, während der Host direkt funktioniert: Browser können ihn nicht öffnen. Fügen Sie die Domain zu den Proxy-Ausnahmen hinzu oder erstellen Sie eine Direct-Regel im Client: %s' ;;
    m039) I18N_TPL='System-Proxy ist aktiviert: %s (%s); über den Proxy: %s' ;;
    m040) I18N_TPL='TEST TEILWEISE BESTANDEN: der Host ist direkt erreichbar (ping/host/curl), aber nicht über den von Browsern genutzten System-Proxy %s' ;;
    m041) I18N_TPL='DNS-Tools gaben NXDOMAIN zurück, aber die E2E-Auflösung war erfolgreich: mögliche IDN-/Resolver-Abweichung (query=%s)' ;;
    m042) I18N_TPL='TEST BESTANDEN: der Host ist erreichbar, TLS und HTTP sind in Ordnung' ;;
    m043) I18N_TPL='TEST TEILWEISE BESTANDEN: der Host ist erreichbar, aber das TLS-Zertifikat hat die Vertrauensprüfung nicht bestanden' ;;
    m044) I18N_TPL='TEST FEHLGESCHLAGEN: es gibt Probleme mit Erreichbarkeit, Namensauflösung oder TLS' ;;
    m045) I18N_TPL='SpoofDPI (lokaler HTTP-Proxy)' ;;
    m046) I18N_TPL='brew services stop spoofdpi (und den System-Proxy auf 127.0.0.1 deaktivieren)' ;;
    m047) I18N_TPL='ByeDPI (ciadpi, lokaler SOCKS-Proxy)' ;;
    m048) I18N_TPL='ciadpi/ByeDPI stoppen und den SOCKS-Proxy aus den Netzwerkeinstellungen entfernen' ;;
    m049) I18N_TPL='Wenn Sie die Abfrage zuvor abgelehnt haben, fragt macOS nicht erneut nach. Gab es keine Abfrage, ist der Ordner durch das System geschützt. In beiden Fällen: Systemeinstellungen → Datenschutz & Sicherheit → Festplattenvollzugriff → %s aktivieren und das Skript erneut ausführen (zum Zurücksetzen früherer Entscheidungen: tccutil reset All%s)' ;;
    m050) I18N_TPL='denied: ... und %s weitere' ;;
    m051) I18N_TPL='%s; ... (%s insgesamt)' ;;
    m052) I18N_TPL='Schritt 7/12 (App-Konfigurationen): macOS verweigerte den Zugriff auf Ordner: %s. VPN-/Proxy-Konfigurationen wurden darin nicht durchsucht. %s' ;;
    m053) I18N_TPL='Die Konfigurationssuche ist unvollständig; dies ist im Bericht vermerkt.' ;;
    m054) I18N_TPL='macOS verweigerte den Zugriff auf Ordner (%s):' ;;
    m055) I18N_TPL='  ... und %s weitere (siehe Bericht)' ;;
    m056) I18N_TPL='macOS zeigt für diese Ordner keine Abfrage an: der Zugriff wird manuell über „Festplattenvollzugriff“ für %s erteilt.' ;;
    m057) I18N_TPL='Systemeinstellungen öffnen und Zugriff jetzt gewähren?' ;;
    m058) I18N_TPL='1. Aktivieren Sie im geöffneten Fenster %s (falls nicht in der Liste: „+“ > Programme > Dienstprogramme > %s).' ;;
    m059) I18N_TPL='2. Falls macOS vorschlägt, %s zu beenden, wählen Sie „Später“, sonst wird die Diagnose unterbrochen.' ;;
    m060) I18N_TPL='3. Kehren Sie hierher zurück und drücken Sie Enter.' ;;
    m061) I18N_TPL='Drücken Sie Enter, sobald der Zugriff gewährt wurde (oder um ohne fortzufahren)... ' ;;
    m062) I18N_TPL='Zugriff gewährt, die Konfigurationssuche wurde vollständig abgeschlossen.' ;;
    m063) I18N_TPL='Der Zugriff ist noch nicht aktiv. Die Berechtigung greift erst nach einem Neustart von %s: starten Sie es neu und führen Sie das Skript erneut aus.' ;;
    m064) I18N_TPL='Der Bericht ist im Finder markiert: Sie können ihn in einen Messenger oder eine E-Mail ziehen.' ;;
    m065) I18N_TPL=', PF: %s %s in Anchor %s' ;;
    m066) I18N_TPL='DPI-Umgehung %s ist aktiv (Anzeichen: %s%s): sie fängt ausgehenden Traffic ab und leitet ihn möglicherweise am VPN-Tunnel vorbei. Stoppen: %s' ;;
    m067) I18N_TPL='DPI-Umgehung %s ist installiert (Anzeichen: %s), derzeit aber nicht aktiv. Falls Probleme nach dem Start auftreten, stoppen: %s' ;;
    m068) I18N_TPL='%s %s in Anchor %s' ;;
    m069) I18N_TPL='PF leitet ausgehenden Traffic um (%s): Pakete können das VPN / die Routing-Tabelle umgehen' ;;
    m070) I18N_TPL='Unabhängige externe Resolver kennen %s nicht, während der System-Resolver nur private Adressen zurückgibt (%s): dies ist eine interne Domain, daher ist ein Fehlschlag von außen erwartbar' ;;
    m071) I18N_TPL='tcpdump: kein DNS/mDNS/LLMNR-Traffic (oder Zeitlimit von %ss)' ;;
    m072) I18N_TPL='kein Nameserver in scutil gefunden' ;;
    m073) I18N_TPL='System-Resolver antwortet nicht' ;;
    m074) I18N_TPL='alle DNS-Server antworten nicht' ;;
    m075) I18N_TPL='für die Domain gilt ein /etc/resolver-Scope' ;;
    m076) I18N_TPL='Domain ist in /etc/hosts vorhanden' ;;
    m077) I18N_TPL='Gegenbeweis: System-Resolver war erfolgreich' ;;
    m078) I18N_TPL='Standardroute über utun' ;;
    m079) I18N_TPL='utun mit einer Adresse aus 198.18/15 gefunden' ;;
    m080) I18N_TPL='aktive utun-Schnittstellen vorhanden' ;;
    m081) I18N_TPL='DNS-Server antworten direkt, aber der System-Resolver schlägt fehl' ;;
    m082) I18N_TPL='ein lokaler Prozess lauscht auf DNS-Port 53' ;;
    m083) I18N_TPL='System-Proxy ist aktiviert' ;;
    m084) I18N_TPL='VPN-/Filter-Netzwerkerweiterungen sind aktiv' ;;
    m085) I18N_TPL='lokaler Abfangprozess fällt mit Resolver-Ausfall zusammen' ;;
    m086) I18N_TPL='PF ist aktiviert' ;;
    m087) I18N_TPL='PF-block-/drop-Regeln vorhanden' ;;
    m088) I18N_TPL='PF-Block-Ereignisse in der letzten Stunde' ;;
    m089) I18N_TPL='Resolver liefern eine private/reservierte IP statt des öffentlichen Konsenses (%s)' ;;
    m090) I18N_TPL='einige Resolver antworten mit einer anderen IP als die Mehrheit (%s)' ;;
    m091) I18N_TPL='Antwortabweichung ist auf VPN-/utun-Pfade beschränkt' ;;
    m092) I18N_TPL='Antwortabweichung außerhalb des VPN: wahrscheinlich das lokale Netz/der ISP, nicht das VPN' ;;
    m093) I18N_TPL='unabhängige externe Resolver (nicht aus der Systemkonfiguration) lösen die Domain ebenfalls nicht auf' ;;
    m094) I18N_TPL='DNS über UDP:53 zu externen Resolvern schlägt fehl, aber DoH (443) funktioniert: deutet auf selektive Blockierung des DNS-Ports hin' ;;
    m095) I18N_TPL='unabhängige Resolver antworten normal, der System-Resolver jedoch nicht: das Problem ist lokal' ;;
    m096) I18N_TPL='unbekannt' ;;
    m097) I18N_TPL='DPI-Umgehung ist aktiv: %s' ;;
    m098) I18N_TPL='in Anchor' ;;
    m099) I18N_TPL='PF leitet ausgehenden Traffic um: %s' ;;
    m100) I18N_TPL='DNS löst die Domain auf, aber die TCP-Verbindung kommt nicht zustande' ;;
    m101) I18N_TPL='die Zieladresse ist privat (%s): die Ressource liegt hinter dem VPN, während der abgefangene Traffic über das Gateway der physischen Schnittstelle geht' ;;
    m102) I18N_TPL='System-Proxy %s (%s) übernimmt den Browser-Traffic, während die Zieladresse in Tunnel %s geroutet wird' ;;
    m103) I18N_TPL='direkt lässt sich der Host öffnen, über den System-Proxy nicht (%s)' ;;
    m104) I18N_TPL='der Name wird vom DNS des Tunnels %s aufgelöst, aber der Traffic zur Adresse geht über %s' ;;
    m105) I18N_TPL='der DNS eines anderen Tunnels (%s) steht in der Resolver-Reihenfolge an erster Stelle und kennt die Domain nicht, während der DNS des benötigten Tunnels sie kennt' ;;
    m106) I18N_TPL='identische Routen auf mehreren Schnittstellen einschließlich utun' ;;
    m107) I18N_TPL='%s Tunnel/Proxys sind gleichzeitig aktiv' ;;
    m108) I18N_TPL='Problem auf Ebene der DNS-Konfiguration/des Resolvers' ;;
    m109) I18N_TPL='Der Name lässt sich möglicherweise selbst ohne explizite Netzwerksperren nicht auflösen' ;;
    m110) I18N_TPL='DNS-Routing-Problem über VPN/utun' ;;
    m111) I18N_TPL='DNS-Anfragen gehen möglicherweise über eine unerwartete Schnittstelle' ;;
    m112) I18N_TPL='Lokales Abfangen/Verändern von DNS-Traffic' ;;
    m113) I18N_TPL='Ein lokaler Agent verändert möglicherweise das DNS-/Proxy-Verhalten' ;;
    m114) I18N_TPL='Filterrichtlinien (PF/Firewall) beeinflussen DNS' ;;
    m115) I18N_TPL='DNS-Anfragen werden möglicherweise durch OS-Regeln blockiert' ;;
    m116) I18N_TPL='sudo pfctl -a '\''<anchor>'\'' -sr und die Software stoppen, die den Anchor geladen hat' ;;
    m117) I18N_TPL='Eine DPI-Umgehung (zapret und ähnliche) fängt Traffic ab und leitet ihn am VPN / an der Routing-Tabelle vorbei' ;;
    m118) I18N_TPL='TCP 80/443 zu Ressourcen hinter dem VPN (und einigen externen) hängt bis zum Timeout, obwohl DNS in Ordnung ist' ;;
    m119) I18N_TPL='%s; danach den Test wiederholen' ;;
    m120) I18N_TPL='nur einen Client verbunden lassen' ;;
    m121) I18N_TPL='Tunnel-Überlagerung: zwei VPN-/Proxy-Clients konkurrieren um denselben Traffic' ;;
    m122) I18N_TPL='ping/host funktionieren, aber die Website öffnet sich im Browser nicht (oder umgekehrt)' ;;
    m123) I18N_TPL='behalten: %s; beheben: %s' ;;
    m124) I18N_TPL='Das Problem liegt außerhalb dieses Rechners: die Domain wird von außen gefiltert/ist unerreichbar, nicht nur wegen der lokalen VPN-/DNS-Konfiguration' ;;
    m125) I18N_TPL='Lokale Einstellungen sind möglicherweise irrelevant: das Problem liegt auf Seiten des Netzes/ISPs/der Domain' ;;
    m126) I18N_TPL='Domain von einem anderen Gerät/Netz aus prüfen; manuell: curl -H '\''accept: application/dns-json'\'' '\''https://cloudflare-dns.com/dns-query?name=<domain>&type=A'\''' ;;
    m127) I18N_TPL='Externe IP unterscheidet sich zwischen russischen (%s) und globalen (%s) Diensten: Split-Routing / VPN ist aktiv' ;;
    m128) I18N_TPL='Externe IP über System-Proxy %s (%s) unterscheidet sich von der direkten (%s): Browser gehen über eine andere Adresse ins Netz' ;;
    m129) I18N_TPL='IP-Adressen des Geräts' ;;
    m130) I18N_TPL=' (Standardroute)' ;;
    m131) I18N_TPL=' (Tunnel)' ;;
    m132) I18N_TPL='Lokal' ;;
    m133) I18N_TPL='Lokale Schnittstellen-IPs: nicht erkannt' ;;
    m134) I18N_TPL='Externe IP: übersprungen (--no-external-dns oder curl nicht verfügbar)' ;;
    m135) I18N_TPL='Extern (direkt, RU & global): %s' ;;
    m136) I18N_TPL='Extern (direkt, RU / global): %s / %s (unterschiedlich — Split-Routing)' ;;
    m137) I18N_TPL='Extern (direkt, RU / global): %s / %s' ;;
    m138) I18N_TPL='Extern (direkt): weder über russische noch über globale Dienste verfügbar' ;;
    m139) I18N_TPL='Extern (über Proxy %s): %s' ;;
    m140) I18N_TPL='Extern (über Proxy %s, RU / global): %s / %s' ;;
    m141) I18N_TPL='Tunnel und Proxys für %s' ;;
    m142) I18N_TPL='sein DNS wird zuerst gefragt und kennt die Domain nicht' ;;
    m143) I18N_TPL='übernimmt den Traffic zur Adresse' ;;
    m144) I18N_TPL='Browser senden Anfragen an ihn, er leitet sie am VPN vorbei' ;;
    m145) I18N_TPL='behalten' ;;
    m146) I18N_TPL='Konflikt' ;;
    m147) I18N_TPL='betrifft diese Domain nicht' ;;
    m148) I18N_TPL='Für den Diagnosebericht erfasste Daten' ;;
    m149) I18N_TPL='Netzwerkeinstellungen: DNS, System-Proxys, Routing-Tabelle und PF-Firewall-Regeln' ;;
    m150) I18N_TPL='IP-Adressen des Geräts: lokale Schnittstellen-IPs (IPv4/IPv6, Gateway, DHCP) und externe öffentliche IPs über russische und globale Dienste' ;;
    m151) I18N_TPL='VPN-/Proxy-Apps: laufende Prozesse, Startdienste und Namen von Konfigurationsordnern (Dateiinhalte werden nicht gelesen)' ;;
    m152) I18N_TPL='Diagnose: gefilterte DNS-/NetworkExtension-Protokolle und eine kurze DNS-Paketaufzeichnung' ;;
    m153) I18N_TPL='Der Bericht wird nur lokal gespeichert (%s) und niemals automatisch hochgeladen. Beachten Sie vor dem Teilen, dass er Ihre IP-Adressen enthält.' ;;
    m154) I18N_TPL='Sind Sie mit der Erfassung dieser Daten und der Erstellung des Berichts einverstanden?' ;;
    m155) I18N_TPL='Abgebrochen: es wurde keine Berichtsdatei erstellt.' ;;
    m156) I18N_TPL='Ungültiges --domain: das Format name.zone ist erforderlich' ;;
    m157) I18N_TPL='DNS- / VPN- / Proxy-Diagnose für macOS' ;;
    m158) I18N_TPL='Benutzer: %s' ;;
    m159) I18N_TPL='Host: %s   Skriptversion: %s' ;;
    m160) I18N_TPL='>> Vollständige DNS+VPN/Proxy-Diagnose (%s)' ;;
    m161) I18N_TPL='Zu prüfende Domain' ;;
    m162) I18N_TPL='Lateinische oder kyrillische Buchstaben im Format name.zone (z. B. example.com).' ;;
    m163) I18N_TPL='Kein Terminal zur Eingabe der Domain vorhanden. Übergeben Sie sie mit --domain=<host>.' ;;
    m164) I18N_TPL='Keine Domain eingegeben. Bitte erneut versuchen.' ;;
    m165) I18N_TPL='Ungültige Domain: das Format name.zone ist erforderlich (ein einzelner Punkt ohne Labels ist nicht zulässig).' ;;
    m166) I18N_TPL='Nicht-ASCII-Domain (IDN)' ;;
    m167) I18N_TPL='Punycode für DNS-Anfragen: %s → %s' ;;
    m168) I18N_TPL='python3 wird benötigt, aber /usr/bin/python3 ist ohne Command Line Tools nicht verfügbar.' ;;
    m169) I18N_TPL='Wechsle zur Installation von Homebrew + python3.' ;;
    m170) I18N_TPL='python3 wird für eine Nicht-ASCII-Domain benötigt, wurde aber nicht gefunden.' ;;
    m171) I18N_TPL='Homebrew und python3 installieren?' ;;
    m172) I18N_TPL='Für eine Nicht-ASCII-Domain wird python3 benötigt (wandelt die Domain in Punycode um), und Homebrew ist auf diesem Mac nicht installiert.\nDie Installation erfolgt automatisch und kann einige Minuten dauern.' ;;
    m173) I18N_TPL='Homebrew wird installiert...' ;;
    m174) I18N_TPL='python3 über Homebrew installieren?' ;;
    m175) I18N_TPL='Wird benötigt, um eine Nicht-ASCII-Domain in Punycode umzuwandeln.' ;;
    m176) I18N_TPL='python3 wird über Homebrew installiert' ;;
    m177) I18N_TPL='python3 installiert' ;;
    m178) I18N_TPL='python3 konnte nicht über Homebrew installiert werden' ;;
    m179) I18N_TPL='Die Domain konnte nicht automatisch in Punycode umgewandelt werden.' ;;
    m180) I18N_TPL='Punycode-Domain für DNS-Anfragen' ;;
    m181) I18N_TPL='Zum Beispiel xn--... Enter drücken, um die ursprüngliche Domain beizubehalten.' ;;
    m182) I18N_TPL='Verwende die manuell angegebene Abfrage-Domain: %s' ;;
    m183) I18N_TPL='1/12 DNS-Einstellungen erfassen (scutil)' ;;
    m184) I18N_TPL='Erstelle einen einzelnen Snapshot: scutil --dns' ;;
    m185) I18N_TPL='Lese System-Proxys: scutil --proxy' ;;
    m186) I18N_TPL='Erfasse grundlegende Resolver-Fakten (nameserver_count)' ;;
    m187) I18N_TPL='>> scutil --dns (DNS-Einstellungen)' ;;
    m188) I18N_TPL='\n>> scutil --proxy (Proxy)' ;;
    m189) I18N_TPL='2/12 PF: Status/Anchors/Regeln' ;;
    m190) I18N_TPL='Lese pfctl: info / anchors / rules' ;;
    m191) I18N_TPL='Durchlaufe alle Anchors (einschließlich com.apple/*): suche nach route-to/rdr/divert' ;;
    m192) I18N_TPL='Erfasse, ob PF aktiviert ist' ;;
    m193) I18N_TPL='\n>> PF: Status, Anchors, Regeln' ;;
    m194) I18N_TPL='\n>> PF_ANCHOR_RULES (nat/rdr + filter je Anchor)' ;;
    m195) I18N_TPL='3/12 VPN-/Proxy-Netzwerkerweiterungen' ;;
    m196) I18N_TPL='Prüfe neagent (falls verfügbar)' ;;
    m197) I18N_TPL='Lese systemextensionsctl list' ;;
    m198) I18N_TPL='\n>> VPN-/Proxy-Netzwerkerweiterungen' ;;
    m199) I18N_TPL='neagent nicht gefunden, überspringe' ;;
    m200) I18N_TPL='\n>> systemextensionsctl list' ;;
    m201) I18N_TPL='4/12 VPN-/Proxy-/PF-Prozesse' ;;
    m202) I18N_TPL='Suche nach VPN-/Proxy-/Filter-/DPI-Umgehungs-Prozessen via pgrep' ;;
    m203) I18N_TPL='\n>> VPN-/Proxy-/PF-PROZESSE' ;;
    m204) I18N_TPL='5/12 Startdienste' ;;
    m205) I18N_TPL='Prüfe launchctl (user + system) und plist-Dienste von VPN/Proxy/DPI-Umgehung' ;;
    m206) I18N_TPL='\n>> Startdienste (launchd) VPN/Proxy' ;;
    m207) I18N_TPL='\n>> Startdienste (launchd, System-Domain)' ;;
    m208) I18N_TPL='\n>> Startdienst-plists' ;;
    m209) I18N_TPL='6/12 DNS-Traffic und PF-Blocks' ;;
    m210) I18N_TPL='Kurze DNS/mDNS/LLMNR-Aufzeichnung: tcpdump' ;;
    m211) I18N_TPL='Suche nach PF-Block-Ereignissen der letzten Stunde' ;;
    m212) I18N_TPL='\n>> DNS-Traffic (30 Pakete)' ;;
    m213) I18N_TPL='\n>> PF-Blocks (1h)' ;;
    m214) I18N_TPL='Keine PF-Block-Ereignisse in der letzten Stunde gefunden' ;;
    m215) I18N_TPL='7/12 App-Konfigurationen' ;;
    m216) I18N_TPL='Suche nach VPN-/Proxy-Konfigurationen anhand von Ordnernamen in ~/Library (Dateiinhalte werden nicht gelesen).' ;;
    m217) I18N_TPL='Falls einige Ordner nicht zugänglich sind, bietet das Skript an, Zugriff zu gewähren (macOS fragt ggf. auch selbst nach); ohne Zugriff bleibt dieser Schritt unvollständig.' ;;
    m218) I18N_TPL='Scanne typische Konfigurationspfade von VPN-/Proxy-Apps' ;;
    m219) I18N_TPL='Suche nach DPI-Umgehungstools (ZapretMac, zapret, SpoofDPI, ByeDPI)' ;;
    m220) I18N_TPL='\n>> App-Konfigurationen' ;;
    m221) I18N_TPL='8/12 Lokale Port-Listener' ;;
    m222) I18N_TPL='Prüfe, wer /dev/pf hält' ;;
    m223) I18N_TPL='Prüfe TCP-LISTEN- und UDP-Sockets auf DNS-/Proxy-Ports' ;;
    m224) I18N_TPL='\n>> /dev/pf-Benutzer' ;;
    m225) I18N_TPL='\n>> Proxy-/DNS-TCP-Ports (LISTEN)' ;;
    m226) I18N_TPL='\n>> DNS-UDP-Sockets' ;;
    m227) I18N_TPL='9/12 Netzwerkdienste und Proxys' ;;
    m228) I18N_TPL='Durchlaufe Netzwerkdienste' ;;
    m229) I18N_TPL='Lese DNS/Proxy/PAC/Bypass für jeden Dienst' ;;
    m230) I18N_TPL='\n>> Netzwerkdienste' ;;
    m231) I18N_TPL='\n--- Dienst: %s ---' ;;
    m232) I18N_TPL='10/12 Protokolle von DNS-Resolver und Netzwerkerweiterungen' ;;
    m233) I18N_TPL='Gefilterte mDNSResponder-Protokolle (query/fail/timeout)' ;;
    m234) I18N_TPL='Gefilterte NetworkExtension-Protokolle (dns/proxy/tunnel/fail)' ;;
    m235) I18N_TPL='\n>> mDNSResponder-Protokolle (3m)' ;;
    m236) I18N_TPL='\n>> Netzwerkerweiterungs-Protokolle (3m)' ;;
    m237) I18N_TPL='11/12 Prüfung der DNS-Verfügbarkeit' ;;
    m238) I18N_TPL='Sammle DNS-Server aus scutil/networksetup/resolv.conf' ;;
    m239) I18N_TPL='Lese Standardroute und utun-Bestand (RFC198.18-Marker)' ;;
    m240) I18N_TPL='Lese Routing-Tabelle: netstat -rn' ;;
    m241) I18N_TPL='Prüfe die Domain über DNS-Server und den System-Resolver (A)' ;;
    m242) I18N_TPL='\n>> DNS-Verfügbarkeit (%s)' ;;
    m243) I18N_TPL='keine' ;;
    m244) I18N_TPL='Gefundene DNS-Server: %s' ;;
    m245) I18N_TPL='\n>> Routing (netstat -rn)' ;;
    m246) I18N_TPL='note=utun in default nur in der allgemeinen/IPv6-lastigen netstat-Ansicht sichtbar; dies kann unter macOS normal sein' ;;
    m247) I18N_TPL='\n>> INTERFACE_IP_ADDRESSES (aktive IPv4/IPv6)' ;;
    m248) I18N_TPL='Standardschnittstelle %s hat eine Link-Local-Adresse (%s): DHCP hat keine IP zugewiesen' ;;
    m249) I18N_TPL='\n>> UTUN-Schnittstellen (Bestand)' ;;
    m250) I18N_TPL='Standardroute über %s mit Tunnel-Adresse %s (198.18/15)' ;;
    m251) I18N_TPL='\n>> Wi-Fi manuelle DNS/Proxy-Einstellungen' ;;
    m252) I18N_TPL='Wi-Fi DNS: nicht manuell gesetzt (DHCP/Auto)' ;;
    m253) I18N_TPL='Wi-Fi DNS: manuell gesetzt -> %s' ;;
    m254) I18N_TPL='unbekannt' ;;
    m255) I18N_TPL='Wi-Fi HTTP-Proxy: %s' ;;
    m256) I18N_TPL='Wi-Fi HTTPS-Proxy: %s' ;;
    m257) I18N_TPL='Wi-Fi PAC: %s' ;;
    m258) I18N_TPL='OK %s [A] status=%s answers=%s ips=%s' ;;
    m259) I18N_TPL='FEHLER %s [A] reason=%s answers=%s' ;;
    m260) I18N_TPL='OK System-Resolver [A] status=%s answers=%s ips=%s' ;;
    m261) I18N_TPL='FEHLER System-Resolver [A] reason=%s answers=%s' ;;
    m262) I18N_TPL='Der System-Resolver löst %s (A) nicht auf' ;;
    m263) I18N_TPL='FEHLER %s [A] reason=%s' ;;
    m264) I18N_TPL='OK %s [A]' ;;
    m265) I18N_TPL='FEHLER System-Resolver [A]' ;;
    m266) I18N_TPL='Der System-Resolver löst %s nicht auf (nslookup)' ;;
    m267) I18N_TPL='OK System-Resolver [A]' ;;
    m268) I18N_TPL='dig/nslookup nicht gefunden, DNS-Prüfung wird übersprungen' ;;
    m269) I18N_TPL='12/12 Heuristik, Scoped Probe und abschließende Klassifizierung' ;;
    m270) I18N_TPL='Wende Ursachen-Heuristiken an (proxy/pf/hosts/resolver/utun)' ;;
    m271) I18N_TPL='SCUTIL_SCOPED_NS_PROBE: prüfe die Domain über Scoped Nameserver' ;;
    m272) I18N_TPL='Tunnel-Überlagerung: System-Proxy vs. VPN-Routen, utun-Besitzer, Browser-Pfad über den Proxy' ;;
    m273) I18N_TPL='Erstelle DNS_ONLY_RESULT, E2E_RESULT, PRIMARY_CLASSIFICATION und EVIDENCE_MATRIX' ;;
    m274) I18N_TPL='Keine DNS-Server in scutil --dns gefunden' ;;
    m275) I18N_TPL='PF ist aktiviert und enthält block-/drop-Regeln: DNS-Filterung ist möglich' ;;
    m276) I18N_TPL='Lokale Prozesse lauschen auf Port 53 und der System-DNS verweist auf sie: %s' ;;
    m277) I18N_TPL='Port 53 wird von %sbelegt, aber der System-DNS verweist nicht darauf: Dies beeinträchtigt die Namensauflösung nicht (typischerweise Portweiterleitung von lima/docker)' ;;
    m278) I18N_TPL='Benutzerdefinierte Resolver-Dateien existieren in /etc/resolver' ;;
    m279) I18N_TPL='\n>> /etc/resolver (Dateien)' ;;
    m280) I18N_TPL='Ein benutzerdefinierter /etc/resolver-Scope gilt für %s' ;;
    m281) I18N_TPL='Benutzerdefinierte Einträge existieren in /etc/hosts' ;;
    m282) I18N_TPL='Domain %s in /etc/hosts gefunden' ;;
    m283) I18N_TPL='VPN-/Filter-Netzwerkerweiterungen sind aktiv: DNS-Filterung ist möglich' ;;
    m284) I18N_TPL='Aktive utun-Schnittstellen (UP+RUNNING+inet): %s' ;;
    m285) I18N_TPL='Standardroute über utun (IPv4 netstat -f inet): %s' ;;
    m286) I18N_TPL='Standardroute über utun (route get): %s' ;;
    m287) I18N_TPL='\n>> Mögliche Ursachen für DNS-Probleme' ;;
    m288) I18N_TPL='Keine offensichtlichen Ursachen durch die Heuristik gefunden' ;;
    m289) I18N_TPL='\n>> BERICHT UNVOLLSTÄNDIG: Einschränkungen der Prüfung' ;;
    m290) I18N_TPL='\n>> Zur Information (keine Probleme)' ;;
    m291) I18N_TPL='Prüfergebnis' ;;
    m292) I18N_TPL='Direkt (ping, host, curl, Apps ohne Proxy): der Host lässt sich öffnen' ;;
    m293) I18N_TPL='Direkt (ping, host, curl, Apps ohne Proxy): der Host lässt sich nicht öffnen' ;;
    m294) I18N_TPL='Über den System-Proxy %s (Browser): der Host lässt sich öffnen' ;;
    m295) I18N_TPL='Über den System-Proxy %s (Browser): der Host lässt sich nicht öffnen' ;;
    m296) I18N_TPL='Keine offensichtlichen DNS-Probleme durch die Heuristik gefunden.' ;;
    m297) I18N_TPL='Mögliche Probleme' ;;
    m298) I18N_TPL='Zur Information (keine Probleme)' ;;
    m299) I18N_TPL='Bericht unvollständig: einige Prüfungen wurden nicht durchgeführt' ;;
    m300) I18N_TPL='Bericht' ;;
    m301) I18N_TPL='Gespeichert unter: %s%s%s' ;;
    m302) I18N_TPL='Festplattenzugriff' ;;
    m303) I18N_TPL='Festplattenvollzugriff für %s wurde nur während der Ausführung des Skripts benötigt.' ;;
    m304) I18N_TPL='Sie können ihn deaktivieren: Systemeinstellungen > Datenschutz & Sicherheit > Festplattenvollzugriff > %s ausschalten.' ;;
    *) I18N_TPL="" ;;
  esac
}
i18n_lookup() {
  local lang="$1" key="$2"
  I18N_TPL=""
  case "$lang" in
    ru) i18n_ru "$key" ;;
    zh) i18n_zh "$key" ;;
    tr) i18n_tr "$key" ;;
    es) i18n_es "$key" ;;
    de) i18n_de "$key" ;;
    *) i18n_en "$key" ;;
  esac
  if [ -z "$I18N_TPL" ]; then
    i18n_en "$key"
  fi
}
# <<< I18N_CATALOG_END
txm() {
  local key="$1"
  shift
  i18n_lookup "$LANG_UI" "$key"
  # shellcheck disable=SC2059
  printf "$I18N_TPL" "$@"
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
      case "$LANG_UI" in
        ru)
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
Язык: DNS_DIAG_LANG=ru|en|zh|tr|es|de (по умолчанию определяется по языку macOS).
USAGE
          ;;
        zh)
          cat <<'USAGE'
Usage: macos-dns-test.sh [--domain=<host>] [--yes] [--output=<path>] [--verify-integrity] [--no-external-dns] [--no-open]

  --domain=<host>       跳过交互式输入，直接测试该域名。
  --yes                 自动确认所有 y/n 提示（包括安装 Homebrew/python3）。
  --output=<path>       将报告写入指定路径，而不是 ./<user>_<host>_dns_diag_<ts>.txt。
  --verify-integrity    运行前将脚本 sha256 与仓库中的 checksums.txt 比对
                        （需要本地克隆，且 scripts/integrity-lib.sh 位于脚本同级目录；
                        "curl | bash" 一行命令模式不支持此检查，详见 README）。
  --no-external-dns     不向独立外部 DNS/DoH（1.1.1.1、8.8.8.8、Cloudflare/Google DoH）
                        和公网 IP 查询服务发送额外请求。
  --no-open             完成后不自动打开访达并选中报告文件。

不带参数时脚本以交互模式运行。
语言：DNS_DIAG_LANG=ru|en|zh|tr|es|de（默认跟随 macOS 系统语言）。
USAGE
          ;;
        tr)
          cat <<'USAGE'
Usage: macos-dns-test.sh [--domain=<host>] [--yes] [--output=<path>] [--verify-integrity] [--no-external-dns] [--no-open]

  --domain=<host>       Etkileşimli girişi atla ve bu alan adını test et.
  --yes                 Tüm evet/hayır sorularını otomatik onayla (Homebrew/python3 kurulumu dahil).
  --output=<path>       Raporu ./<user>_<host>_dns_diag_<ts>.txt yerine belirtilen dosyaya yaz.
  --verify-integrity    Çalıştırmadan önce betiğin sha256 değerini depodaki checksums.txt ile doğrula
                        (yerel klon gerektirir: scripts/integrity-lib.sh betiğin yanında olmalıdır;
                        tek satırlık "curl | bash" kullanımında kullanılamaz, README'ye bakın).
  --no-external-dns     Bağımsız harici DNS/DoH (1.1.1.1, 8.8.8.8, Cloudflare/Google DoH)
                        ve harici IP sorgu servislerine ek istek gönderme.
  --no-open             Tamamlandığında raporu Finder'da açma.

Parametresiz çalıştırıldığında betik etkileşimli modda çalışır.
Dil: DNS_DIAG_LANG=ru|en|zh|tr|es|de (varsayılan olarak macOS dilini kullanır).
USAGE
          ;;
        es)
          cat <<'USAGE'
Usage: macos-dns-test.sh [--domain=<host>] [--yes] [--output=<path>] [--verify-integrity] [--no-external-dns] [--no-open]

  --domain=<host>       Omitir la entrada interactiva y probar este dominio.
  --yes                 Confirmar automáticamente todas las preguntas s/n (incluida la instalación de Homebrew/python3).
  --output=<path>       Escribir el informe en la ruta indicada en lugar de ./<user>_<host>_dns_diag_<ts>.txt.
  --verify-integrity    Antes de ejecutar, comparar el sha256 del script con checksums.txt del repositorio
                        (requiere un clon local con scripts/integrity-lib.sh junto al script;
                        no disponible para el comando "curl | bash", consulta el README).
  --no-external-dns     No realizar consultas adicionales a DNS/DoH externos (1.1.1.1, 8.8.8.8,
                        Cloudflare/Google DoH) ni a servicios de detección de IP externa.
  --no-open             No abrir Finder con el informe seleccionado al terminar.

Sin argumentos el script funciona en modo interactivo.
Idioma: DNS_DIAG_LANG=ru|en|zh|tr|es|de (por defecto según el idioma de macOS).
USAGE
          ;;
        de)
          cat <<'USAGE'
Usage: macos-dns-test.sh [--domain=<host>] [--yes] [--output=<path>] [--verify-integrity] [--no-external-dns] [--no-open]

  --domain=<host>       Interaktive Eingabe überspringen und diese Domain testen.
  --yes                 Alle Ja/Nein-Abfragen automatisch bestätigen (inkl. Installation von Homebrew/python3).
  --output=<path>       Bericht in die angegebene Datei statt ./<user>_<host>_dns_diag_<ts>.txt schreiben.
  --verify-integrity    Vor dem Start die sha256-Prüfsumme mit checksums.txt aus dem Repository vergleichen
                        (erfordert einen lokalen Klon mit scripts/integrity-lib.sh neben dem Skript;
                        für "curl | bash" nicht verfügbar, siehe README).
  --no-external-dns     Keine zusätzlichen Anfragen an externe DNS/DoH-Server (1.1.1.1, 8.8.8.8,
                        Cloudflare/Google DoH) oder externe IP-Dienste senden.
  --no-open             Finder am Ende nicht mit ausgewähltem Bericht öffnen.

Ohne Flags läuft das Skript interaktiv.
Sprache: DNS_DIAG_LANG=ru|en|zh|tr|es|de (Standard: macOS-Systemsprache).
USAGE
          ;;
        *)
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
Language: DNS_DIAG_LANG=ru|en|zh|tr|es|de (defaults to macOS language).
USAGE
          ;;
      esac
      exit 0
      ;;
    *)
      echo "$(txm m001 "$_arg")" >&2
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
      echo "$(txm m002)" >&2
      exit 1
    fi
    echo "$(txm m003)"
  else
    echo "$(txm m004)" >&2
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
  title "$(txm m005)"
  info "$(txm m006)"
  info "$(txm m007)"
  printf '\n'
  if sudo -v -p "$(txm m008)"; then
    (
      while :; do
        sudo -n true 2>/dev/null || exit 0
        sleep 50
      done
    ) &
    SUDO_KEEPALIVE_PID=$!
  else
    warn "$(txm m009)"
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
    printf '  %s›%s %s%s%s\n' "$YELLOW" "$RESET" "$DETAIL" "$(txm m010)" "$RESET"
    return 0
  fi
  case "$LANG_UI" in
    ru) if [ "$default" = "y" ]; then hint="[Д/н]"; else hint="[д/Н]"; fi ;;
    de) if [ "$default" = "y" ]; then hint="[J/n]"; else hint="[j/N]"; fi ;;
    es) if [ "$default" = "y" ]; then hint="[S/n]"; else hint="[s/N]"; fi ;;
    tr) if [ "$default" = "y" ]; then hint="[E/h]"; else hint="[e/H]"; fi ;;
    *)  if [ "$default" = "y" ]; then hint="[Y/n]"; else hint="[y/N]"; fi ;;
  esac
  while :; do
    printf '  %s›%s %s%s%s ' "$YELLOW" "$RESET" "$YELLOW" "$hint" "$RESET"
    read -r -u 3 reply || return 1
    case "${reply:-}" in
      "") [ "$default" = "y" ]; return ;;
      y|Y|yes|YES|д|Д|да|Да|ДА|j|J|ja|Ja|JA|s|S|si|Si|SI|sí|Sí|SÍ|e|E|evet|Evet|EVET|是) return 0 ;;
      n|N|no|NO|н|Н|нет|Нет|НЕТ|nein|Nein|NEIN|h|H|hayir|hayır|Hayir|Hayır|HAYIR|否) return 1 ;;
      *) warn "$(txm m011)" ;;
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
      add_cause "$(txm m012 "$srv" "$TEST_DOMAIN" "$reason")"
    fi
  done

  if [ "$expected" -gt 0 ]; then
    if [ "$SCOPED_OK_UTUN" -gt 0 ] && [ "$SCOPED_OK_NONUTUN" -eq 0 ]; then
      add_note "$(txm m013 "$TEST_DOMAIN" "$expected_list")"
    else
      add_note "$(txm m014 "$TEST_DOMAIN" "$expected_list")"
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

report_service_proxies() {
  # macOS хранит адрес и порт даже после отключения прокси. В отчёте
  # оставляем для него только статус, а включённые прокси и ошибки — целиком.
  local svc="$1" http https
  if http="$(networksetup -getwebproxy "$svc" 2>&1)" && [ "${http%%$'\n'*}" = "Enabled: No" ]; then
    http=off
  fi
  if https="$(networksetup -getsecurewebproxy "$svc" 2>&1)" && [ "${https%%$'\n'*}" = "Enabled: No" ]; then
    https=off
  fi
  if [ "${https%%$'\n'*}" = "Enabled: Yes" ] ||
    networksetup -getsocksfirewallproxy "$svc" 2>/dev/null | grep -q '^Enabled: Yes'; then
    PROXY_SERVICES="${PROXY_SERVICES:+$PROXY_SERVICES
}$svc"
  fi
  if [ "$http" = off ] && [ "$https" = off ]; then
    echo "http_proxy=off https_proxy=off"
  else
    printf '[HTTP]\n%s\n[HTTPS]\n%s\n' "$http" "$https"
  fi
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
  [ -n "$pcomm" ] && out="$out, $(txm m015) $pcomm"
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
      txm m016 ;;
    dns:*wireguard*) txm m017 ;;
    dns:*tailscale*) txm m018 ;;
    dns:*happ*|dns:*v2raytun*|dns:*hiddify*|dns:*clash*|dns:*xray*|dns:*sing-box*|dns:*shadowrocket*)
      txm m019 ;;
    route:*happ*|route:*v2raytun*|route:*hiddify*|route:*clash*|route:*xray*|route:*sing-box*|route:*shadowrocket*|proxy:*)
      txm m020 ;;
    route:*)
      txm m021 ;;
    *) txm m022 ;;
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
        case "$eff_iface" in \~*) probable="$(txm m023)" ;; esac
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
      conflict_label="$(txm m024) $detail"
      app="$(fact_value overlay system_proxy_owner)"
    else
      conflict_label="$(tunnel_label "$t")"
      app="$(utun_owner_of "$t")"
    fi
    hint="$(client_fix_hint "$app" "$kind")"
    case "$kind" in
      dns)
        # Отдельная причина: DNS-наложение раньше никак не объяснялось.
        needed_disp_gen="${needed_label:-$(txm m025)}"
        needed_disp_nom="${needed_label:-$(txm m026)}"
        add_cause "$(txm m027 "$detail" "$conflict_label" "$probable" "$order" "$domain" "$needed_disp_gen" "$needed_disp_nom" "$conflict_label" "$domain" "$hint")"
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
    echo "utun_owner: $(txm m028)" >> "$OUT"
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
    owner_desc="$(txm m029)"
    if proxy_host_is_local "$phost"; then
      owner_desc="$(txm m030)"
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
      add_cause "$(txm m031 "$domain" "$dns_iface" "${dns_owner:+ ($dns_owner)}" "$target_ip" "$target_iface" "${target_owner:+ ($target_owner)}")"
    else
      emit_fact overlay dns_route_mismatch_kind no_vpn_route "route -n get"
      add_cause "$(txm m032 "$domain" "$dns_iface" "$target_ip" "$target_iface")"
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
  bypass_cmd="networksetup -setproxybypassdomains \"${svc_list:-<$(txm m033)>}\""
  while IFS= read -r p; do
    [ -n "$p" ] && bypass_cmd="$bypass_cmd \"$p\""
  done <<< "$exceptions"
  bypass_cmd="$bypass_cmd \"$suffix\""

  if [ -n "$sel" ] && [ "$in_exc" = "no" ] && printf '%s' "${target_iface:-}" | grep -q '^utun'; then
    emit_fact overlay proxy_captures_vpn_target yes "scutil --proxy + route"
  fi

  if [ -z "$sel" ]; then
    if [ -n "$pac_url" ]; then
      add_note "$(txm m034 "$pac_url" "$domain")"
    fi
  elif [ "$in_exc" = "yes" ]; then
    add_note "$(txm m035 "$endpoint" "$owner_desc" "$domain")"
  elif [ "$PROXY_E2E_VERDICT" = "PASS" ]; then
    add_note "$(txm m036 "$domain" "$endpoint" "$owner_desc")"
  elif [ "$direct_verdict" = "PASS" ] && has_fact overlay proxy_captures_vpn_target yes; then
    emit_fact overlay proxy_tunnel_overlay yes "direct PASS + proxy FAIL"
    add_cause "$(txm m037 "$domain" "$target_ip" "$target_iface" "${target_owner:+ ($target_owner)}" "$endpoint" "$owner_desc" "$(fact_value overlay proxy_probe_note)" "${suffix}" "$bypass_cmd")"
  elif [ "$direct_verdict" = "PASS" ]; then
    add_cause "$(txm m038 "$endpoint" "$owner_desc" "$domain" "$(fact_value overlay proxy_probe_note)" "$bypass_cmd")"
  else
    add_cause "$(txm m039 "$endpoint" "$owner_desc" "$PROXY_E2E_VERDICT")"
  fi
  echo "proxy_tunnel_overlay=$(has_fact overlay proxy_tunnel_overlay yes && echo yes || echo no)" >> "$OUT"
  run_tunnel_arbitration "$domain" "${target_ip:-}" "${target_iface:-}"
}

proxy_partial_status() {
  txm m040 "${PROXY_ENDPOINT:-}"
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
    add_cause "$(txm m041 "$TEST_DOMAIN_QUERY")"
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
    human_status="$(txm m042)"
  elif [ "$DNS_ONLY_VERDICT" = "PASS" ] && [ "$host_reachable" = "yes" ] && [ "$tls_trust_ok" = "no" ]; then
    human_status="$(txm m043)"
  else
    human_status="$(txm m044)"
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
    spoofdpi "$(txm m045)" 'spoofdpi' 'spoofdpi' 'spoofdpi' '-' \
      "$(txm m046)" \
    byedpi "$(txm m047)" 'byedpi|ciadpi' 'ciadpi|byedpi' 'byedpi|ciadpi' '-' \
      "$(txm m048)"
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
  printf '%s' "$(txm m049 "${app}" "${bundle:+ $bundle}")"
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
  [ "$denied_count" -gt 10 ] && echo "$(txm m050 "$((denied_count - 10))")" >> "$OUT"
  echo "hint: $(tcc_recovery_hint)" >> "$OUT"
  emit_fact coverage app_config_scan incomplete "find ~/Library,/Applications"
  shown="$(join_by_semicolon "${APP_SCAN_DENIED[@]:0:3}")"
  [ "$denied_count" -gt 3 ] && shown="$(txm m051 "$shown" "$denied_count")"
  add_coverage_gap "$(txm m052 "$shown" "$(tcc_recovery_hint)")"
}

# Вывод в консоль после шага 7: какие папки недоступны и что с этим делать.
print_app_scan_denied() {
  [ "${#APP_SCAN_DENIED[@]}" -gt 0 ] || return 0
  stop_step_spinner
  # Если только что предлагали выдать доступ — пути уже показаны, не повторяем.
  [ "${APP_SCAN_ACCESS_REQUESTED:-0}" = "1" ] || print_app_scan_denied_paths
  warn "$(txm m053)"
  [ "${APP_SCAN_ACCESS_REQUESTED:-0}" = "1" ] || info "$(tcc_recovery_hint)"
}

print_app_scan_denied_paths() {
  # Тильда через переменную: в bash 3.2 (macOS) "\~" в замене оставляет обратный слэш.
  local d tilde='~'
  warn "$(txm m054 "${#APP_SCAN_DENIED[@]}")"
  for d in "${APP_SCAN_DENIED[@]:0:5}"; do
    info "  ${d/#"$HOME"/$tilde}"
  done
  [ "${#APP_SCAN_DENIED[@]}" -gt 5 ] && info "$(txm m055 "$(( ${#APP_SCAN_DENIED[@]} - 5 ))")"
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
  info "$(txm m056 "$app")"
  ask_yes_no "$(txm m057)" y || return 0
  APP_SCAN_ACCESS_REQUESTED=1
  open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles" >/dev/null 2>&1 || true
  info "$(txm m058 "$app" "$app")"
  info "$(txm m059 "$app")"
  info "$(txm m060)"
  # fd 3 — TTY пользователя (см. exec 3</dev/tty в начале); в тестах подменяется.
  printf '  %s›%s %s' "$YELLOW" "$RESET" "$(txm m061)"
  read -r -u "${APP_SCAN_INPUT_FD:-3}" reply || true
  scan_app_config_paths "$@"
  if [ "${#APP_SCAN_DENIED[@]}" -eq 0 ]; then
    ok "$(txm m062)"
    FDA_GRANTED_NOW=1
  else
    warn "$(txm m063 "$app")"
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
  info "$(txm m064)"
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
      redir_text="$(txm m065 "$r_kind" "$r_target" "$r_anchor")"
    fi
    emit_fact interceptor dpi_bypass_tool "id=$id;title=$title;active=$active;evidence=$ev;redirect=${redir_rec:--};stop=$stop" "dpi signatures"
    if [ "$active" = "yes" ]; then
      any_active=yes
      add_cause "$(txm m066 "$title" "$ev" "$redir_text" "$stop")"
    else
      add_note "$(txm m067 "$title" "$ev" "$stop")"
    fi
  done < <(dpi_bypass_signatures)

  emit_fact interceptor dpi_bypass_present "$any_present" "dpi signatures"
  emit_fact interceptor dpi_bypass_active "$any_active" "dpi signatures"

  while IFS= read -r rec; do
    [ -z "$rec" ] && continue
    emit_fact policy pf_traffic_redirect_rule "$rec" "pfctl -a <anchor>"
    if ! printf '%s' "$attributed_anchors" | grep -Fxq "${rec%%|*}"; then
      IFS='|' read -r r_anchor r_kind r_target <<< "$rec"
      unattributed+=("$(txm m068 "$r_kind" "$r_target" "$r_anchor")")
    fi
  done <<< "$redirects"
  if [ -n "$redirects" ]; then
    emit_fact policy pf_traffic_redirect yes "pfctl -a <anchor>"
  else
    emit_fact policy pf_traffic_redirect no "pfctl -a <anchor>"
  fi
  if [ "${#unattributed[@]}" -gt 0 ]; then
    emit_fact policy pf_traffic_redirect_unattributed yes "pfctl -a <anchor>"
    add_cause "$(txm m069 "$(join_by_semicolon "${unattributed[@]}")")"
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
    add_note "$(txm m070 "$TEST_DOMAIN" "$(system_resolver_ips)")"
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
    echo "$(txm m071 "${secs}")" >> "$OUT"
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
    ev_resolver+=("$(txm m072)")
  fi
  if has_fact resolver system_resolver_ok no; then
    score_resolver=$((score_resolver + 30))
    ev_resolver+=("$(txm m073)")
  fi
  if has_fact resolver dns_servers_all_fail yes; then
    score_resolver=$((score_resolver + 40))
    ev_resolver+=("$(txm m074)")
  fi
  if has_fact resolver test_domain_resolver_scope yes; then
    score_resolver=$((score_resolver + 25))
    ev_resolver+=("$(txm m075)")
  fi
  if has_fact resolver test_domain_hosts_override yes; then
    score_resolver=$((score_resolver + 40))
    ev_resolver+=("$(txm m076)")
  fi
  if has_fact resolver system_resolver_ok yes; then
    score_resolver=$((score_resolver - 25))
    ev_resolver+=("$(txm m077)")
  fi

  if has_fact route default_via_utun yes; then
    score_route=$((score_route + 20))
    ev_route+=("$(txm m078)")
  fi
  if has_fact route utun_rfc19818_present yes; then
    score_route=$((score_route + 10))
    ev_route+=("$(txm m079)")
  fi
  if has_fact route active_utun yes; then
    score_route=$((score_route + 20))
    ev_route+=("$(txm m080)")
  fi
  if has_fact resolver system_resolver_ok no && has_fact resolver dns_servers_any_ok yes; then
    score_route=$((score_route + 40))
    ev_route+=("$(txm m081)")
  fi

  if has_fact interceptor local_dns_listener_in_use yes; then
    score_interceptor=$((score_interceptor + 40))
    ev_interceptor+=("$(txm m082)")
  fi
  if has_fact interceptor system_proxy_enabled yes; then
    score_interceptor=$((score_interceptor + 20))
    ev_interceptor+=("$(txm m083)")
  fi
  if has_fact interceptor active_network_extension yes; then
    score_interceptor=$((score_interceptor + 20))
    ev_interceptor+=("$(txm m084)")
  fi
  if has_fact interceptor local_dns_listener_in_use yes && has_fact resolver system_resolver_ok no; then
    score_interceptor=$((score_interceptor + 40))
    ev_interceptor+=("$(txm m085)")
  fi

  if has_fact policy pf_enabled yes; then
    score_policy=$((score_policy + 20))
    ev_policy+=("$(txm m086)")
  fi
  if has_fact policy pf_block_rules yes; then
    score_policy=$((score_policy + 40))
    ev_policy+=("$(txm m087)")
  fi
  if has_fact policy pf_blocks_recent yes; then
    score_policy=$((score_policy + 40))
    ev_policy+=("$(txm m088)")
  fi

  if [ "$cross_private_suspect_count" -gt 0 ]; then
    score_interceptor=$((score_interceptor + 45))
    ev_interceptor+=("$(txm m089 "$cross_private_suspect_count")")
  elif [ "$cross_mismatch_count" -gt 0 ]; then
    score_interceptor=$((score_interceptor + 20))
    ev_interceptor+=("$(txm m090 "$cross_mismatch_count")")
  fi
  if has_fact route cross_mismatch_utun_only yes; then
    score_route=$((score_route + 25))
    ev_route+=("$(txm m091)")
  fi
  if has_fact interceptor cross_mismatch_nonutun_only yes; then
    score_interceptor=$((score_interceptor + 25))
    ev_interceptor+=("$(txm m092)")
  fi
  if has_fact external probe_skipped no; then
    if has_fact external any_ok no && has_fact external all_timeout no \
      && ! has_fact external internal_domain_expected yes; then
      score_external=$((score_external + 50))
      ev_external+=("$(txm m093)")
    fi
    if has_fact external udp53_blocked_but_doh_ok yes; then
      score_external=$((score_external + 35))
      ev_external+=("$(txm m094)")
    fi
    if has_fact external any_ok yes && has_fact resolver system_resolver_ok no; then
      score_interceptor=$((score_interceptor + 20))
      ev_interceptor+=("$(txm m095)")
    fi
  fi

  # DPI-обход (zapret и аналоги): трафик перехватывается и уходит мимо маршрутизации/VPN.
  if has_fact interceptor dpi_bypass_active yes; then
    dpi_titles="$(awk -F'\t' '$2=="interceptor"&&$3=="dpi_bypass_tool"&&$4 ~ /;active=yes;/ {
      t=$4; sub(/.*;title=/, "", t); sub(/;.*/, "", t); printf "%s%s", (n++ ? ", " : ""), t }' "$FACTS_FILE")"
    score_dpi=$((score_dpi + 50))
    dpi_titles_disp="${dpi_titles:-$(txm m096)}"
    ev_dpi+=("$(txm m097 "$dpi_titles_disp")")
  fi
  if has_fact policy pf_traffic_redirect yes; then
    dpi_redirects="$(awk -F'\t' -v in_anchor="$(txm m098)" '$2=="policy"&&$3=="pf_traffic_redirect_rule" {
      split($4, p, "|"); printf "%s%s %s %s %s", (n++ ? ", " : ""), p[2], p[3], in_anchor, p[1] }' "$FACTS_FILE")"
    score_dpi=$((score_dpi + 25))
    ev_dpi+=("$(txm m099 "$dpi_redirects")")
  fi
  if [ "$score_dpi" -gt 0 ] && has_fact e2e resolve_phase ok && has_fact e2e connect_phase fail; then
    score_dpi=$((score_dpi + 20))
    ev_dpi+=("$(txm m100)")
    if system_resolver_ips_all_private; then
      score_dpi=$((score_dpi + 10))
      ev_dpi+=("$(txm m101 "$(system_resolver_ips)")")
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
    ev_overlay+=("$(txm m102 "$ov_proxy" "${ov_proxy_owner:-?}" "$ov_iface")")
  fi
  if has_fact e2e verdict PASS && { has_fact overlay proxy_probe_verdict FAIL || has_fact overlay proxy_probe_verdict DEGRADED; }; then
    score_overlay=$((score_overlay + 45))
    ev_overlay+=("$(txm m103 "$(fact_value overlay proxy_probe_note)")")
  fi
  if has_fact overlay dns_route_mismatch yes; then
    score_overlay=$((score_overlay + 50))
    ev_overlay+=("$(txm m104 "$ov_dns_iface" "$ov_iface")")
  fi
  if awk -F'\t' '$2=="overlay"&&$3=="conflict"&&$4 ~ /^[^|]*\|dns\|/{f=1} END{exit !f}' "$FACTS_FILE"; then
    score_overlay=$((score_overlay + 60))
    ev_overlay+=("$(txm m105 "$(awk -F'\t' '$2=="overlay"&&$3=="conflict"&&$4 ~ /\|dns\|/{split($4,p,"|"); print p[1] " " p[3]; exit}' "$FACTS_FILE")")")
  fi
  if [ "$score_overlay" -gt 0 ] && has_fact overlay route_overlap yes; then
    score_overlay=$((score_overlay + 15))
    ev_overlay+=("$(txm m106)")
  fi
  if [ "$score_overlay" -gt 0 ] && has_fact overlay multiple_interceptors; then
    ov_count="$(fact_value overlay multiple_interceptors)"
    score_overlay=$((score_overlay + 10))
    ev_overlay+=("$(txm m107 "$ov_count")")
  fi
  [ "$score_overlay" -gt 100 ] && score_overlay=100

  if [ "$score_resolver" -gt 0 ]; then
    add_hypothesis "$score_resolver" "resolver" \
      "$(txm m108)" \
      "$(join_by_semicolon "${ev_resolver[@]}")" \
      "$(txm m109)" \
      "scutil --dns; cat /etc/resolver/*; grep -vE '^(#|$)' /etc/hosts"
  fi
  if [ "$score_route" -gt 0 ]; then
    add_hypothesis "$score_route" "route" \
      "$(txm m110)" \
      "$(join_by_semicolon "${ev_route[@]}")" \
      "$(txm m111)" \
      "route -n get default; netstat -rn | grep '^default'"
  fi
  if [ "$score_interceptor" -gt 0 ]; then
    add_hypothesis "$score_interceptor" "interceptor" \
      "$(txm m112)" \
      "$(join_by_semicolon "${ev_interceptor[@]}")" \
      "$(txm m113)" \
      "sudo lsof -nP -iTCP:53 -iUDP:53; systemextensionsctl list"
  fi
  if [ "$score_policy" -gt 0 ]; then
    add_hypothesis "$score_policy" "policy" \
      "$(txm m114)" \
      "$(join_by_semicolon "${ev_policy[@]}")" \
      "$(txm m115)" \
      "sudo pfctl -sr; sudo log show --predicate 'subsystem == \"com.apple.pf\"' --last 1h"
  fi
  if [ "$score_dpi" -gt 0 ]; then
    dpi_stop="$(awk -F'\t' '$2=="interceptor"&&$3=="dpi_bypass_tool"&&$4 ~ /;active=yes;/ {
      t=$4; sub(/.*;stop=/, "", t); printf "%s%s", (n++ ? "; " : ""), t }' "$FACTS_FILE")"
    dpi_stop_disp="${dpi_stop:-$(txm m116)}"
    add_hypothesis "$score_dpi" "dpi_bypass" \
      "$(txm m117)" \
      "$(join_by_semicolon "${ev_dpi[@]}")" \
      "$(txm m118)" \
      "$(txm m119 "$dpi_stop_disp")"
  fi
  if [ "$score_overlay" -gt 0 ]; then
    overlay_keep_disp="$(fact_value overlay keep n/a)"
    overlay_fix_disp="$(fact_value overlay fix "$(txm m120)")"
    add_hypothesis "$score_overlay" "overlay" \
      "$(txm m121)" \
      "$(join_by_semicolon "${ev_overlay[@]}")" \
      "$(txm m122)" \
      "$(txm m123 "$overlay_keep_disp" "$overlay_fix_disp")"
  fi
  if [ "$score_external" -gt 0 ]; then
    add_hypothesis "$score_external" "external" \
      "$(txm m124)" \
      "$(join_by_semicolon "${ev_external[@]}")" \
      "$(txm m125)" \
      "$(txm m126)"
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
    # Некоторые сервисы возвращают 127.0.0.1. Такой ответ не определяет
    # внешний IP, поэтому продолжаем опрос остальных сервисов пула.
    ip_is_private "$cand" && return 1
    printf '%s\n' "$cand"
    return 0
  fi
  # Для внешнего IPv6 принимаем глобальные адреса из 2000::/3.
  if printf '%s\n' "$cand" | awk 'length($0) <= 45 && $0 ~ /^[23][[:xdigit:]]{3}:[[:xdigit:]:]+$/ {c=$0; if (gsub(/:/, ":", c) >= 2) ok=1} END{exit !ok}'; then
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
      add_note "$(txm m127 "$ru_ip" "$gl_ip")"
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
        add_note "$(txm m128 "${PROXY_ENDPOINT:-$PROXY_URL}" "$proxy_ref" "$direct_ref")"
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
  title "$(txm m129)"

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
        tag="$(txm m130)"
      elif printf '%s' "$ui" | grep -q '^utun'; then
        tag="$(txm m131)"
      fi
      info "$(txm m132) $ui$tag: ${addr_str:-none}"
    done <<< "$if_rows"
  else
    info "$(txm m133)"
  fi

  ext_skipped="$(fact_value ip external_ip_skipped)"
  if [ "$ext_skipped" = "yes" ]; then
    info "$(txm m134)"
    return 0
  fi

  ru_ip="$(fact_value ip external_direct_ru)"
  gl_ip="$(fact_value ip external_direct_global)"
  ru_ip="${ru_ip:-none}"; gl_ip="${gl_ip:-none}"
  if [ "$ru_ip" != "none" ] && [ "$gl_ip" != "none" ]; then
    if [ "$ru_ip" = "$gl_ip" ]; then
      info "$(txm m135 "$gl_ip")"
    else
      info "$(txm m136 "$ru_ip" "$gl_ip")"
    fi
  elif [ "$ru_ip" != "none" ] || [ "$gl_ip" != "none" ]; then
    info "$(txm m137 "$ru_ip" "$gl_ip")"
  else
    warn "$(txm m138)"
  fi

  if [ -n "${PROXY_ENDPOINT:-}" ]; then
    pru_ip="$(fact_value ip external_proxy_ru)"
    pgl_ip="$(fact_value ip external_proxy_global)"
    pru_ip="${pru_ip:-none}"; pgl_ip="${pgl_ip:-none}"
    if [ "$pru_ip" != "none" ] && [ "$pgl_ip" != "none" ] && [ "$pru_ip" = "$pgl_ip" ]; then
      info "$(txm m139 "$PROXY_ENDPOINT" "$pgl_ip")"
    else
      info "$(txm m140 "$PROXY_ENDPOINT" "$pru_ip" "$pgl_ip")"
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
  title "$(txm m141 "$TEST_DOMAIN")"
  while IFS='|' read -r name role owner reason; do
    [ -z "${name:-}" ] && continue
    why=""
    case "$reason" in
      *dns*) why="$(txm m142)" ;;
      *route*) why="$(txm m143)" ;;
      *proxy*) why="$(txm m144)" ;;
    esac
    case "$role" in
      needed) ok "$(txm m145): $name${owner:+ — $owner}" ;;
      conflict) fail "$(txm m146): $name${owner:+ — $owner}${why:+ ($why)}" ;;
      *) info "$(txm m147): $name${owner:+ — $owner}" ;;
    esac
  done <<< "$roles"
}

confirm_report_consent() {
  title "$(txm m148)"
  info "$(txm m149)"
  info "$(txm m150)"
  info "$(txm m151)"
  info "$(txm m152)"
  info "$(txm m153 "$OUT")"
  if ! ask_yes_no "$(txm m154)" y; then
    info "$(txm m155)"
    return 1
  fi
  return 0
}

TEST_DOMAIN=""
if [ -n "$FLAG_DOMAIN" ]; then
  INPUT_DOMAIN_TRIMMED="$(printf '%s' "$FLAG_DOMAIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  if [ -z "$INPUT_DOMAIN_TRIMMED" ] || ! printf '%s' "$INPUT_DOMAIN_TRIMMED" | grep -Eq '^[^.].*\..*[^.]$'; then
    echo "$(txm m156)" >&2
    exit 2
  fi
  TEST_DOMAIN="$INPUT_DOMAIN_TRIMMED"
fi

title "$(txm m157)"
info "$(txm m158 "${USER_TAG}")"
info "$(txm m159 "${HOST_TAG}" "${SCRIPT_VERSION}")"

if ! confirm_report_consent; then
  exit 0
fi

echo "$(txm m160 "$(date)")" > "$OUT"
echo -e "\n>> RAW_APPENDIX" >> "$OUT"
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo -e "\n>> PRIVILEGE_NOTICE" >> "$OUT"
  echo "run_mode=non_root; elevated_steps_require_sudo=yes" >> "$OUT"
fi

if [ -z "$TEST_DOMAIN" ]; then
  printf '\n%s?%s %s%s%s\n' "$CYAN" "$RESET" "$BOLD" "$(txm m161)" "$RESET"
  info "$(txm m162)"
  while :; do
    printf '  %s›%s ' "$YELLOW" "$RESET"
    if ! read -r -u 3 INPUT_DOMAIN; then
      fail "$(txm m163)" >&2
      exit 2
    fi
    INPUT_DOMAIN_TRIMMED="$(printf '%s' "${INPUT_DOMAIN:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    if [ -z "$INPUT_DOMAIN_TRIMMED" ]; then
      warn "$(txm m164)"
      continue
    fi
    if ! printf '%s' "$INPUT_DOMAIN_TRIMMED" | grep -Eq '^[^.].*\..*[^.]$'; then
      warn "$(txm m165)"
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
      title "$(txm m166)"
      ok "$(txm m167 "$TEST_DOMAIN" "$TEST_DOMAIN_QUERY")"
      emit_fact resolver idn_normalized yes "python3 idna (${PYTHON3_BIN})"
      emit_fact resolver dns_query_domain "$TEST_DOMAIN_QUERY" "idna"
    else
      emit_fact resolver idn_normalized no "python3 idna (${PYTHON3_BIN})"
    fi
  else
    title "$(txm m166)"
    if [ "$PYTHON3_SKIP_REASON" = "apple_stub_missing_clt" ]; then
      warn "$(txm m168)"
      info "$(txm m169)"
      emit_fact resolver idn_normalized no "python3 apple stub skipped"
    else
      warn "$(txm m170)"
      emit_fact resolver idn_normalized no "python3 missing"
    fi
    AUTO_INSTALL_PYTHON_WITH_BREW=no

    if ! command -v brew >/dev/null 2>&1; then
      if ask_yes_no "$(txm m171)" n \
"$(txm m172)"; then
        AUTO_INSTALL_PYTHON_WITH_BREW=yes
        if command -v curl >/dev/null 2>&1; then
          info "$(txm m173)"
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
      if [ "$AUTO_INSTALL_PYTHON_WITH_BREW" = "yes" ] || ask_yes_no "$(txm m174)" n \
"$(txm m175)"; then
        start_step_spinner "$(txm m176)"
        if brew install python >/dev/null 2>&1; then
          stop_step_spinner
          ok "$(txm m177)"
          emit_fact resolver python3_install_attempt success "brew install python"
        else
          stop_step_spinner
          fail "$(txm m178)"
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
        ok "$(txm m167 "$TEST_DOMAIN" "$TEST_DOMAIN_QUERY")"
        emit_fact resolver idn_normalized yes "python3 idna post-install (${PYTHON3_BIN})"
        emit_fact resolver dns_query_domain "$TEST_DOMAIN_QUERY" "idna post-install"
      else
        emit_fact resolver idn_normalized no "python3 idna post-install (${PYTHON3_BIN})"
      fi
    fi

    if [ "$TEST_DOMAIN_QUERY" = "$TEST_DOMAIN" ]; then
      warn "$(txm m179)"
      printf '\n%s?%s %s%s%s\n' "$CYAN" "$RESET" "$BOLD" "$(txm m180)" "$RESET"
      info "$(txm m181)"
      printf '  %s›%s ' "$YELLOW" "$RESET"
      read -r -u 3 MANUAL_PUNY || true
      MANUAL_PUNY_TRIMMED="$(printf '%s' "${MANUAL_PUNY:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
      if [ -n "$MANUAL_PUNY_TRIMMED" ]; then
        TEST_DOMAIN_QUERY="$MANUAL_PUNY_TRIMMED"
        emit_fact resolver idn_normalized yes "manual punycode"
        emit_fact resolver dns_query_domain "$TEST_DOMAIN_QUERY" "manual punycode"
        ok "$(txm m182 "$TEST_DOMAIN_QUERY")"
      fi
    fi
  fi
fi

say_step "$(txm m183)"
say_step_detail "$(txm m184)"
say_step_detail "$(txm m185)"
say_step_detail "$(txm m186)"
# 1. scutil DNS
echo "$(txm m187)" >> "$OUT"
SCUTIL_DNS_RAW="$(scutil --dns 2>&1 || true)"
printf '%s\n' "$SCUTIL_DNS_RAW" >> "$OUT"
echo -e "$(txm m188)" >> "$OUT"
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

say_step "$(txm m189)"
say_step_detail "$(txm m190)"
say_step_detail "$(txm m191)"
say_step_detail "$(txm m192)"
# 2. PF полный
echo -e "$(txm m193)" >> "$OUT"
run_sudo pfctl -s info >> "$OUT" 2>&1
run_sudo pfctl -s rules >> "$OUT" 2>&1
PF_ANCHOR_RAW="$(collect_pf_anchor_rules)"
PF_REDIRECTS="$(printf '%s\n' "$PF_ANCHOR_RAW" | parse_pf_redirect_rules)"
echo -e "$(txm m194)" >> "$OUT"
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

say_step "$(txm m195)"
say_step_detail "$(txm m196)"
say_step_detail "$(txm m197)"
# 3. Сетевые расширения (NetworkExtension)
echo -e "$(txm m198)" >> "$OUT"
if command -v neagent >/dev/null 2>&1; then
  neagent list >> "$OUT" 2>&1
else
  echo "$(txm m199)" >> "$OUT"
fi
echo -e "$(txm m200)" >> "$OUT"
systemextensionsctl list >> "$OUT" 2>&1

say_step "$(txm m201)"
say_step_detail "$(txm m202)"
# 4. ВСЕ процессы VPN/Прокси/PF (расширенный список)
VPN_PROCS="happ|ngate|cryptopro|xray|v2ray|v2rayn|qv2ray|nekoray|sing-box|clash|clashx|clashx-pro|clash-verge|shadowrocket|shadowsocksx|shadowsocksx-ng|shadowsocks|quantumult|surge|loon|stash|kitsunebi|v2box|napsternet|mosdns|dnscrypt-proxy|cloudflared|adguard|nextdns|smartdns|stubby|unbound|coredns|1\\.1\\.1\\.1|outline|wireguard|tailscale|headscale|mullvad|protonvpn|expressvpn|nordvpn|surfshark|pia|privateinternetaccess|ivpn|windscribe|purevpn|vyprvpn|cyberghost|hide\\.me|zenmate|tunnelbear|astrill|hotspotshield|hma|openvpn|viscosity|tunnelblick|shimo|vpntracker|forticlient|paloaltonetworks|globalprotect|pulse|anyconnect|cisco|checkpoint|snx|sophos|sonicwall|zerotier|netbird|privoxy|polipo|3proxy|dante|tinyproxy|squid|mitmproxy|proxifier|proxychains|proxyswitcher|proxynotion|littlesnitch|lulu|tripmode|murus|goodbyedpi|zapret|antizapret|utunws|tpws|dvtws|nfqws|spoofdpi|byedpi|ciadpi|stunnel|obfs4proxy|meek-client|snowflake|tor|psiphon|safing|portmaster|proxynotion|ovpnproxy|unblockpro"
echo -e "$(txm m203)" >> "$OUT"
# На macOS `pgrep -a` значит "включать предков" и печатает только PID; имя даёт -l.
pgrep -il "$VPN_PROCS|neagent|utun|pfctl|socketfilterfw" >> "$OUT" 2>&1 || true
PROC_NAMES="$(ps -axo comm= 2>/dev/null | awk -F/ '{print $NF}' | sort -u)"

say_step "$(txm m204)"
say_step_detail "$(txm m205)"
# 5. Launch plist всех клиентов
LAUNCH_LIST="happ|ngate|cryptopro|xray|v2ray|qv2ray|clash|clashx|shadow|quantumult|surge|loon|stash|sing|nekoray|kitsunebi|v2box|napster|mosdns|dnscrypt|cloudflared|adguard|nextdns|smartdns|stubby|unbound|coredns|outline|wireguard|tailscale|headscale|mullvad|proton|expressvpn|nord|surfshark|pia|privateinternetaccess|ivpn|windscribe|purevpn|vypr|cyberghost|tunnelbear|astrill|hotspotshield|hma|openvpn|viscosity|tunnelblick|shimo|vpntracker|forticlient|paloalto|globalprotect|pulse|anyconnect|cisco|checkpoint|snx|sophos|sonicwall|zerotier|netbird|privoxy|polipo|3proxy|dante|tinyproxy|squid|mitmproxy|proxifier|proxychains|proxyswitcher|socketfilterfw|littlesnitch|lulu|tripmode|murus|icefloor|goodbyedpi|zapret|antizapret|utunws|tpws|dvtws|nfqws|spoofdpi|byedpi|ciadpi|stunnel|obfs4|meek|snowflake|tor|psiphon|safing|portmaster|unblockpro"
echo -e "$(txm m206)" >> "$OUT"
# Без sudo `launchctl list` видит только user-домен: системные демоны
# (/Library/LaunchDaemons, например io.github.flowseal.zapretmac) там не появляются.
LAUNCHD_USER="$(launchctl list 2>/dev/null | grep -iE "$LAUNCH_LIST")"
LAUNCHD_SYSTEM="$(run_sudo launchctl list 2>/dev/null | grep -iE "$LAUNCH_LIST")"
LAUNCHD_PLISTS="$(find /Library/Launch* ~/Library/Launch* -name "*.plist" -print0 2>/dev/null | xargs -0 grep -l -iE "$LAUNCH_LIST" 2>/dev/null | head -20)"
printf '%s\n' "$LAUNCHD_USER" >> "$OUT"
echo -e "$(txm m207)" >> "$OUT"
printf '%s\n' "$LAUNCHD_SYSTEM" >> "$OUT"
echo -e "$(txm m208)" >> "$OUT"
printf '%s\n' "$LAUNCHD_PLISTS" >> "$OUT"
LAUNCHD_RAW="$(printf '%s\n%s\n%s\n' "$LAUNCHD_USER" "$LAUNCHD_SYSTEM" "$LAUNCHD_PLISTS")"

say_step "$(txm m209)"
say_step_detail "$(txm m210)"
say_step_detail "$(txm m211)"
# 6. DNS трафик + блоки
echo -e "$(txm m212)" >> "$OUT"
capture_dns_traffic 5
echo -e "$(txm m213)" >> "$OUT"
PF_BLOCKS="$(run_sudo log show --style compact --predicate 'subsystem == "com.apple.pf"' --last 1h --info 2>/dev/null | grep -i block | head -15 || true)"
if [ -n "$PF_BLOCKS" ]; then
  printf '%s\n' "$PF_BLOCKS" >> "$OUT"
  emit_fact policy pf_blocks_recent yes "log show com.apple.pf"
else
  echo "$(txm m214)" >> "$OUT"
  emit_fact policy pf_blocks_recent no "log show com.apple.pf"
fi

say_step "$(txm m215)"
info "$(txm m216)"
info "$(txm m217)"
say_step_detail "$(txm m218)"
say_step_detail "$(txm m219)"
# 7. Конфиги приложений (папки)
APPS_PATHS="happ|ngate|cryptopro|xray|v2ray|qv2ray|clash|clashx|shadowrocket|shadowsocks|quantumult|surge|loon|stash|adguard|nextdns|wireguard|tailscale|headscale|mullvad|proton|expressvpn|nordvpn|surfshark|pia|privateinternetaccess|ivpn|windscribe|purevpn|vypr|cyberghost|tunnelbear|astrill|openvpn|viscosity|tunnelblick|shimo|vpntracker|globalprotect|forticlient|anyconnect|cisco|zerotier|netbird|littlesnitch|lulu|tripmode|murus|goodbyedpi|zapret|antizapret|spoofdpi|byedpi|ciadpi|unblockpro"
echo -e "$(txm m220)" >> "$OUT"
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

say_step "$(txm m221)"
say_step_detail "$(txm m222)"
say_step_detail "$(txm m223)"
# 8. lsof PF + порты прокси
echo -e "$(txm m224)" >> "$OUT"
run_sudo lsof /dev/pf 2>/dev/null | head -10 >> "$OUT"
echo -e "$(txm m225)" >> "$OUT"
LSOF_PROXY_PORT_ARGS=()
for _port in $SYSTEM_PROXY_LOCAL_PORTS; do
  LSOF_PROXY_PORT_ARGS+=("-iTCP:$_port")
done
run_sudo lsof -nP -sTCP:LISTEN -iTCP:53 -iTCP:5353 -iTCP:1080 -iTCP:8080 -iTCP:40000-50000 ${LSOF_PROXY_PORT_ARGS[@]+"${LSOF_PROXY_PORT_ARGS[@]}"} 2>/dev/null >> "$OUT"
echo -e "$(txm m226)" >> "$OUT"
run_sudo lsof -nP -iUDP:53 -iUDP:5353 -iUDP:5355 2>/dev/null >> "$OUT"

say_step "$(txm m227)"
say_step_detail "$(txm m228)"
say_step_detail "$(txm m229)"
# 9. Сетевые сервисы + прокси настройки по каждому сервису
echo -e "$(txm m230)" >> "$OUT"
networksetup -listallnetworkservices 2>/dev/null | sed '1d' >> "$OUT"
while IFS= read -r svc; do
  [ -z "$svc" ] && continue
  echo -e "$(txm m231 "$svc")" >> "$OUT"
  networksetup -getinfo "$svc" >> "$OUT" 2>&1
  networksetup -getdnsservers "$svc" >> "$OUT" 2>&1
  report_service_proxies "$svc" >> "$OUT"
  networksetup -getautoproxyurl "$svc" >> "$OUT" 2>&1
  networksetup -getproxybypassdomains "$svc" >> "$OUT" 2>&1
done < <(networksetup -listallnetworkservices 2>/dev/null | sed '1d')

say_step "$(txm m232)"
say_step_detail "$(txm m233)"
say_step_detail "$(txm m234)"
# 10. Логи DNS-резолвера и NetworkExtension
echo -e "$(txm m235)" >> "$OUT"
log show --style compact --predicate 'process == "mDNSResponder" AND (eventMessage CONTAINS[c] "query" OR eventMessage CONTAINS[c] "fail" OR eventMessage CONTAINS[c] "timeout" OR eventMessage CONTAINS[c] "nxdomain" OR eventMessage CONTAINS[c] "servfail")' --last 3m | head -500 >> "$OUT" 2>&1
echo -e "$(txm m236)" >> "$OUT"
log show --style compact --predicate 'subsystem == "com.apple.networkextension" AND (eventMessage CONTAINS[c] "dns" OR eventMessage CONTAINS[c] "proxy" OR eventMessage CONTAINS[c] "tunnel" OR eventMessage CONTAINS[c] "drop" OR eventMessage CONTAINS[c] "deny" OR eventMessage CONTAINS[c] "fail")' --last 3m | head -500 >> "$OUT" 2>&1

say_step "$(txm m237)"
say_step_detail "$(txm m238)"
say_step_detail "$(txm m239)"
say_step_detail "$(txm m240)"
say_step_detail "$(txm m241)"
# 11. Проверка доступности DNS
echo -e "$(txm m242 "$TEST_DOMAIN")" >> "$OUT"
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
DNS_SERVERS_DISP="${DNS_SERVERS:-$(txm m243)}"
echo "$(txm m244 "$DNS_SERVERS_DISP")" >> "$OUT"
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
echo -e "$(txm m245)" >> "$OUT"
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
  echo "$(txm m246)" >> "$OUT"
fi

echo -e "$(txm m247)" >> "$OUT"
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
        add_cause "$(txm m248 "$ui" "$v4")"
      fi
    fi
  done <<< "$IFACE_IP_INVENTORY"
else
  echo "none" >> "$OUT"
fi

echo -e "$(txm m249)" >> "$OUT"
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
        add_cause "$(txm m250 "$ui" "$ip")"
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
  echo -e "$(txm m251)" >> "$OUT"
  WIFI_DNS="$(networksetup -getdnsservers "$WIFI_SVC" 2>/dev/null)"
  if printf '%s' "$WIFI_DNS" | grep -q "There aren't any DNS Servers set"; then
    echo "$(txm m252)" >> "$OUT"
  else
    echo "$(txm m253 "$WIFI_DNS")" >> "$OUT"
  fi
  WIFI_PROXY="$(networksetup -getwebproxy "$WIFI_SVC" 2>/dev/null | awk -F': ' '/Enabled:/{print $2; exit}')"
  WIFI_SPROXY="$(networksetup -getsecurewebproxy "$WIFI_SVC" 2>/dev/null | awk -F': ' '/Enabled:/{print $2; exit}')"
  WIFI_PAC="$(networksetup -getautoproxyurl "$WIFI_SVC" 2>/dev/null | awk -F': ' '/Enabled:/{print $2; exit}')"
  WIFI_PROXY_DISP="${WIFI_PROXY:-$(txm m254)}"
  WIFI_SPROXY_DISP="${WIFI_SPROXY:-$(txm m254)}"
  WIFI_PAC_DISP="${WIFI_PAC:-$(txm m254)}"
  echo "$(txm m255 "$WIFI_PROXY_DISP")" >> "$OUT"
  echo "$(txm m256 "$WIFI_SPROXY_DISP")" >> "$OUT"
  echo "$(txm m257 "$WIFI_PAC_DISP")" >> "$OUT"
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
      echo "$(txm m258 "$s" "$PROBE_REASON" "$PROBE_ANS" "$PROBE_IPS")" >> "$OUT"
      DNS_OK=$((DNS_OK + 1))
    else
      echo "$(txm m259 "$s" "$PROBE_REASON" "$PROBE_ANS")" >> "$OUT"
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
    echo "$(txm m260 "$PROBE_REASON" "$PROBE_ANS" "$PROBE_IPS")" >> "$OUT"
    SYS_OK=$((SYS_OK + 1))
  else
    echo "$(txm m261 "$PROBE_REASON" "$PROBE_ANS")" >> "$OUT"
  fi
  emit_fact resolver system_probe "rr=A;result=$PROBE_STATE;reason=$PROBE_REASON;answers=$PROBE_ANS;ips=$PROBE_IPS" "dig system"
  if [ "$SYS_OK" -gt 0 ]; then
    emit_fact resolver system_resolver_ok yes "dig system"
  else
    add_cause "$(txm m262 "$TEST_DOMAIN")"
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
      echo "$(txm m263 "$s" "$(printf '%s\n' "$NS_OUT" | head -1)")" >> "$OUT"
      DNS_SERVER_FAILS+=("$s|$(nslookup_probe "$TEST_DOMAIN_QUERY" "$s" | cut -d'|' -f2)")
      DNS_FAIL=$((DNS_FAIL + 1))
      emit_fact resolver dns_server_probe "server=$s;rr=MIXED;result=fail;reason=NSLOOKUP_ERROR;answers=0" "nslookup"
    else
      echo "$(txm m264 "$s")" >> "$OUT"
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
    echo "$(txm m265)" >> "$OUT"
    add_cause "$(txm m266 "$TEST_DOMAIN")"
    emit_fact resolver system_resolver_ok no "nslookup system"
  else
    echo "$(txm m267)" >> "$OUT"
    emit_fact resolver system_resolver_ok yes "nslookup system"
  fi
else
  echo "$(txm m268)" >> "$OUT"
  emit_fact resolver probe_tool_available no "dig/nslookup"
fi

say_step "$(txm m269)"
say_step_detail "$(txm m270)"
say_step_detail "$(txm m271)"
say_step_detail "E2E curl probe: resolve/connect/tls/http"
say_step_detail "$(txm m272)"
say_step_detail "$(txm m273)"
# 12. Эвристика: возможные причины проблем с DNS
if ! printf '%s\n' "$SCUTIL_DNS_RAW" | grep -q "nameserver\\["; then
  add_cause "$(txm m274)"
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
    add_cause "$(txm m275)"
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
    add_cause "$(txm m276 "$DNS_LISTEN")"
  else
    emit_fact interceptor local_dns_listener_in_use no "lsof :53 + scutil nameserver"
    add_note "$(txm m277 "$(printf '%s' "$DNS_LISTEN" | tr '\n' ' ')")"
  fi
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    emit_fact interceptor local_dns_listener_process "$p" "lsof :53"
  done <<< "$DNS_LISTEN"
else
  emit_fact interceptor local_dns_listener_present no "lsof :53"
fi

if [ -d /etc/resolver ] && [ -n "$(find /etc/resolver -maxdepth 1 -type f 2>/dev/null | head -1)" ]; then
  add_cause "$(txm m278)"
  echo -e "$(txm m279)" >> "$OUT"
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
    add_cause "$(txm m280 "$TEST_DOMAIN")"
  fi
else
  emit_fact resolver custom_resolver_files no "/etc/resolver"
  emit_fact resolver test_domain_resolver_scope no "/etc/resolver scope"
fi

if grep -vE '^\s*#|^\s*$' /etc/hosts | grep -vE 'localhost|broadcasthost|ip6-' >/dev/null; then
  add_cause "$(txm m281)"
  emit_fact resolver custom_hosts_entries yes "/etc/hosts"

  TEST_DOMAIN_ERE="$(escape_ere "$TEST_DOMAIN")"
  if grep -vE '^\s*#|^\s*$' /etc/hosts | grep -Eiq "(^|[[:space:]])$TEST_DOMAIN_ERE([[:space:]]|$)"; then
    emit_fact resolver test_domain_hosts_override yes "/etc/hosts"
    add_cause "$(txm m282 "$TEST_DOMAIN")"
  else
    emit_fact resolver test_domain_hosts_override no "/etc/hosts"
  fi
else
  emit_fact resolver custom_hosts_entries no "/etc/hosts"
  emit_fact resolver test_domain_hosts_override no "/etc/hosts"
fi

if systemextensionsctl list 2>/dev/null | grep -Eiq 'activated[[:space:]]+enabled.*(tailscale|wireguard|cloudflare|nextdns|adguard|proton|mullvad|nord|surfshark|expressvpn|cisco|forti|globalprotect|littlesnitch|lulu|tripmode|clash|happ|ngate|v2ray|xray)'; then
  add_cause "$(txm m283)"
  emit_fact interceptor active_network_extension yes "systemextensionsctl list"
else
  emit_fact interceptor active_network_extension no "systemextensionsctl list"
fi

ACTIVE_UTUNS="$(ifconfig 2>/dev/null | awk 'BEGIN{RS="";} $1 ~ /^utun[0-9]+:$/ {if ($0 ~ /UP/ && $0 ~ /RUNNING/ && $0 ~ /inet /) {sub(":","",$1); print $1}}' | sort -u)"
if [ -n "$ACTIVE_UTUNS" ]; then
  add_cause "$(txm m284 "$ACTIVE_UTUNS")"
  emit_fact route active_utun yes "ifconfig utun*"
else
  emit_fact route active_utun no "ifconfig utun*"
fi
if [ -n "$DEFAULT_UTUNS_V4" ]; then
  DEFAULT_UTUNS_INLINE="$(printf '%s' "$DEFAULT_UTUNS_V4" | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
  add_cause "$(txm m285 "$DEFAULT_UTUNS_INLINE")"
fi
if [ -n "${DEFAULT_ROUTE_IF:-}" ] && printf '%s' "$DEFAULT_ROUTE_IF" | grep -q '^utun'; then
  add_cause "$(txm m286 "$DEFAULT_ROUTE_IF")"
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

echo -e "$(txm m287)" >> "$OUT"
if [ "${#CAUSES[@]}" -eq 0 ]; then
  echo "$(txm m288)" >> "$OUT"
else
  for c in "${CAUSES[@]}"; do
    echo "- $c" >> "$OUT"
  done
fi
if [ "${#COVERAGE_GAPS[@]}" -gt 0 ]; then
  echo -e "$(txm m289)" >> "$OUT"
  for c in "${COVERAGE_GAPS[@]}"; do
    echo "- $c" >> "$OUT"
  done
fi
if [ "${#NOTES[@]}" -gt 0 ]; then
  echo -e "$(txm m290)" >> "$OUT"
  for c in "${NOTES[@]}"; do
    echo "- $c" >> "$OUT"
  done
fi

flush_step_details

title "$(txm m291)"
if [ "$E2E_VERDICT" = "PASS" ] && { [ "$PROXY_E2E_VERDICT" = "FAIL" ] || [ "$PROXY_E2E_VERDICT" = "DEGRADED" ]; }; then
  printf '  %s%s! %s%s\n' "$BOLD" "$YELLOW" "$(proxy_partial_status)" "$RESET"
elif [ "$DNS_ONLY_VERDICT" = "PASS" ] && [ "$E2E_VERDICT" = "PASS" ]; then
  printf '  %s%s✓ %s%s\n' "$BOLD" "$GREEN" "$(txm m042)" "$RESET"
elif [ "$DNS_ONLY_VERDICT" = "PASS" ] && [ "$PRIMARY_CLASSIFICATION" = "tls_certificate_or_trust_issue" ]; then
  printf '  %s%s! %s%s\n' "$BOLD" "$YELLOW" "$(txm m043)" "$RESET"
else
  printf '  %s%s✗ %s%s\n' "$BOLD" "$RED" "$(txm m044)" "$RESET"
fi
if [ "$PROXY_E2E_VERDICT" != "not_run" ]; then
  if [ "$E2E_VERDICT" = "PASS" ]; then
    ok "$(txm m292)"
  else
    fail "$(txm m293)"
  fi
  if [ "$PROXY_E2E_VERDICT" = "PASS" ]; then
    ok "$(txm m294 "$PROXY_ENDPOINT")"
  else
    fail "$(txm m295 "$PROXY_ENDPOINT")"
  fi
fi
print_tunnel_roles
print_device_ips
if [ "${#CAUSES[@]}" -eq 0 ]; then
  ok "$(txm m296)"
else
  title "$(txm m297)"
  for c in "${CAUSES[@]}"; do
    warn "$c"
  done
fi
if [ "${#NOTES[@]}" -gt 0 ]; then
  title "$(txm m298)"
  for c in "${NOTES[@]}"; do
    info "$c"
  done
fi
if [ "${#COVERAGE_GAPS[@]}" -gt 0 ]; then
  title "$(txm m299)"
  for c in "${COVERAGE_GAPS[@]}"; do
    warn "$c"
  done
fi
title "$(txm m300)"
info "$(txm m301 "${MAGENTA}" "${OUT}" "${RESET}")"
reveal_report_in_finder "$OUT"
# «Полный доступ к диску» — широкое разрешение: предлагаем вернуть его обратно,
# но только если этот запуск сам его запрашивал.
if [ "$FDA_GRANTED_NOW" -eq 1 ]; then
  title "$(txm m302)"
  info "$(txm m303 "$(terminal_app_name)")"
  info "$(txm m304 "$(terminal_app_name)")"
fi
printf '\n'
