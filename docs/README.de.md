<p align="center">

[Русский](../README.md) | [English](../README.md#english) | [中文](README.zh.md) | [Türkçe](README.tr.md) | [Español](README.es.md) | **Deutsch**

</p>

<p align="center">
  <img src="../assets/readme/hero.svg" width="100%" alt="macOS DNS/VPN-Diagnose: Ein Durchlauf erstellt einen Netzwerk-Schnappschuss und zeigt, auf welcher Schicht (DNS, Tunnel, TLS …) der Zugriff auf eine Domain fehlschlägt">
</p>

<p align="center">
  <a href="https://github.com/f0nwa/macos-dns-vpn-diagnostic/actions/workflows/ci.yml"><img src="https://github.com/f0nwa/macos-dns-vpn-diagnostic/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="#voraussetzungen"><img src="https://img.shields.io/badge/platform-macOS-black.svg" alt="Platform: macOS"></a>
  <a href="../macos-dns-test.sh"><img src="https://img.shields.io/badge/shell-bash_3.2+-4EAA25.svg?logo=gnubash&logoColor=white" alt="Shell: Bash 3.2+"></a>
  <a href="../.github/workflows/ci.yml"><img src="https://img.shields.io/badge/linted-shellcheck-yellow.svg" alt="Linted with ShellCheck"></a>
</p>

**`macos-dns-test.sh`** ist ein Skript zur Diagnose von DNS-, VPN-/Proxy- und Netzwerkfilter-Problemen unter macOS. Es erstellt einen vollständigen Netzwerk-Schnappschuss, prüft eine Domain über jeden Auflösungsweg sowie mit einer End-to-End-Anfrage und benennt anschließend die wahrscheinlichste Ursache und die Schicht, auf der der Zugriff fehlschlägt. Das Ergebnis ist ein Textbericht, den Sie direkt an den Support weiterleiten können.

- [Schnellstart](#schnellstart)
- [Was Sie erhalten](#was-sie-erhalten)
- [Wie es funktioniert](#wie-es-funktioniert)
- [Ordnerzugriff und Datenschutz](#ordnerzugriff-und-datenschutz)
- [Voraussetzungen](#voraussetzungen)
- [Flags](#flags)
- [Mitwirken](#mitwirken)
- [Lizenz](#lizenz)

## Schnellstart

```bash
DNS_DIAG_LANG=de bash <(curl -fsSL "https://raw.githubusercontent.com/f0nwa/macos-dns-vpn-diagnostic/main/macos-dns-test.sh")
```

<details>
<summary>Zuerst herunterladen und prüfen, dann ausführen</summary>

```bash
curl -fL "https://raw.githubusercontent.com/f0nwa/macos-dns-vpn-diagnostic/main/macos-dns-test.sh" -o /tmp/macos-dns-test.sh
DNS_DIAG_LANG=de bash /tmp/macos-dns-test.sh
```

Aus einem lokalen Klon: `./macos-dns-test.sh`.

</details>

Was dabei passiert:

1. Das Skript fragt nach der zu prüfenden Domain — in lateinischer oder kyrillischer Schrift, im Format `name.zone`.
2. Es erklärt, warum ein Administratorpasswort benötigt wird (bei der Eingabe werden keine Zeichen angezeigt — das ist normal) und fordert es an: Einige Prüfungen erfordern `sudo`.
3. Für kyrillische (IDN-)Domains wird `python3` benötigt. Fehlt es, bietet das Skript an, `Homebrew + python3` zu installieren oder die Punycode-Form manuell einzugeben.
4. In Schritt `7/12` verweigert macOS möglicherweise den Zugriff auf einige Ordner in `~/Library`. In diesem Fall listet das Skript die betroffenen Ordner auf und bietet an, den Zugriff zu gewähren — Details finden Sie im Abschnitt [Ordnerzugriff und Datenschutz](#ordnerzugriff-und-datenschutz).
5. Am Ende zeigt es den Block „Prüfergebnis“ (Urteil, mögliche Probleme, Hinweise) sowie den Pfad zum Bericht an und öffnet den Finder mit markierter Berichtsdatei, sodass sie direkt in einen Messenger oder eine E-Mail gezogen werden kann.
6. Falls während dieses Durchlaufs der „Festplattenvollzugriff“ für Terminal gewährt wurde, erinnert das Skript daran, ihn wieder zu deaktivieren.

Die Sprache der Benutzeroberfläche und des Berichts wird automatisch anhand der macOS-Sprache gewählt (`ru|en|zh|tr|es|de`). Um eine Sprache festzulegen, setzen Sie `DNS_DIAG_LANG=de` (bzw. `ru`, `en`, `zh`, `tr` oder `es`) vor dem Startbefehl. Auf einem deutschsprachigen macOS ist `DNS_DIAG_LANG=de` optional und wird automatisch ausgewählt.

> [!WARNING]
> **Prüfen Sie den Bericht vor dem Versenden:** Er enthält lokale und externe IP-Adressen, Hostnamen, Dateipfade sowie Auszüge aus Systemprotokollen. Vor Beginn der Datenerfassung zeigt das Skript eine Übersicht der gesammelten Daten an und bittet um Zustimmung zur Erstellung des Berichts (mit `--yes` wird automatisch zugestimmt).

## Was Sie erhalten

Ein Bericht `<user>_<host>_dns_diag_<YYYYMMDD_HHMMSS>.txt` im aktuellen Verzeichnis. Am besten beginnen Sie mit den Zusammenfassungsabschnitten (die folgenden Werte sind ein Beispiel):

```text
>> E2E_RESULT
url=https://example.com
resolve_phase=ok
connect_phase=ok
tls_phase=fail
http_phase=not_run
verdict=FAIL

>> PRIMARY_CLASSIFICATION
PRIMARY_CLASSIFICATION=tls_certificate_or_trust_issue
MOST_LIKELY_LAYER=tls
HUMAN_STATUS=TEST TEILWEISE BESTANDEN: Host ist erreichbar, aber das TLS-Zertifikat hat die Vertrauensprüfung nicht bestanden

>> EXEC_SUMMARY
1. [HIGH/70] TLS certificate untrusted (layer=tls)
   evidence: connect ok, tls handshake fail
   next: Zertifikat des abfangenden Proxys/Filters prüfen
```

Danach folgen `DNS_ONLY_RESULT` (Ergebnis pro Resolver), `EVIDENCE_MATRIX` (alle Hypothesen mit Belegen, Konfidenzstufe und nächstem Prüfschritt), „Mögliche Ursachen für DNS-Probleme“ sowie „Zur Information (keine Probleme)“ — Einträge, die verdächtig wirken, aber kein Problem darstellen (z. B. `NXDOMAIN` von einem lokalen DNS bei Split-DNS über VPN). Konnte eine Prüfung nicht durchgeführt werden, endet der Bericht mit dem Block **„BERICHT UNVOLLSTÄNDIG“** inklusive Begründung.

## Wie es funktioniert

<p align="center">
  <img src="../assets/readme/how-it-works.svg" width="100%" alt="Vier Phasen: System-Schnappschuss (Schritte 1–10), DNS-Server und Routen (Schritt 11), VPN-Pfade, externe Resolver und E2E-Anfrage (Schritt 12), Urteil und Bericht">
</p>

**System-Schnappschuss (Schritte 1–10).** DNS- und Proxy-Einstellungen (`scutil`, `networksetup`), PF-Firewall samt aller Anker, Netzwerk-Erweiterungen und VPN-/Proxy-Prozesse, `launchd`-Dienste, lokale Port-Listener, ein kurzer Mitschnitt des DNS-Datenverkehrs sowie `mDNSResponder`- und NetworkExtension-Protokolle.

**DNS-Server und Routen (Schritt 11).** Die Domain wird über jeden gefundenen DNS-Server (`scutil`, `networksetup`, `/etc/resolv.conf`) und über den System-Resolver geprüft. Zudem werden Standardroute, Routingtabelle und `utun`-Schnittstellen erfasst.

**VPN-Pfade, externe Resolver und E2E (Schritt 12).** Die Domain wird über die Scoped-Resolver jeder Schnittstelle einschließlich VPN (`utun`) unter Berücksichtigung von `/etc/resolver` und `/etc/hosts` geprüft. Anschließend erfolgen Abfragen über unabhängige Resolver von Cloudflare und Google (UDP-53, TCP-53, DoH), deren Antworten mit denen des Systems verglichen werden. So lässt sich erkennen, ob DNS lokal defekt oder manipuliert ist, die Domain von außen blockiert wird oder lediglich Port 53 gefiltert wird. Schließlich durchläuft `curl` die gesamte Kette: resolve → connect → TLS → HTTP.

**Urteil.** Die gesammelten Fakten werden zu Hypothesen mit einer Konfidenzstufe (`HIGH`/`MED`/`LOW`) je Schicht zusammengeführt: Resolver, Tunnel, Route, PF-Richtlinien, Traffic-Interceptor, TLS, externes Netzwerk.

Was das Skript über gewöhnliche Prüfungen hinaus erkennt:

- **Routing-Umgehungen in PF.** Regeln wie `route-to`, `rdr` und `divert-to` in allen Ankern (einschließlich verschachtelter `com.apple/*`-Anker), die Datenverkehr an der Routingtabelle vorbeileiten.
- **DPI-Umgehungstools.** ZapretMac (Flowseal), zapret (`tpws`/`dvtws`), SpoofDPI und ByeDPI (`ciadpi`) — anhand von Diensten, Prozessen, Installationspfaden und PF-Ankern. Das Skript unterscheidet zwischen einem laufenden und einem lediglich installierten Tool und gibt Hinweise zum Beenden. Typisches Symptom: DNS funktioniert einwandfrei, aber Verbindungen zu Ressourcen hinter dem VPN laufen in einen Timeout, weil der Datenverkehr über WLAN/Ethernet am Tunnel vorbeigeht.
- **Split-DNS.** Wenn eine Domain nur über das VPN aufgelöst wird, gilt das Fehlschlagen anderer DNS-Server nicht als Problem.
- **Tunnel-Überlagerung.** Wenn zwei Clients gleichzeitig aktiv sind — etwa wenn Happ (xray) einen System-Proxy auf `127.0.0.1:10809` setzt, während ein Firmen-VPN (NGate, AnyConnect …) eine `utun`-Schnittstelle mit Routen ins interne Netz öffnet. `ping` und `host` folgen der Routingtabelle und funktionieren, Browser leiten Anfragen jedoch über den System-Proxy am VPN vorbei. Das Skript ermittelt die Besitzer des Proxys und jeder `utun`-Schnittstelle, wiederholt die Browser-Anfrage über den System-Proxy (`PROXY_E2E_RESULT`), vergleicht sie mit dem direkten Weg und schlägt vor, welche Domain in die Proxy-Ausnahmen bzw. eine `direct`-Regel aufgenommen werden sollte. Außerdem erkennt es Routenkonflikte, bei denen der DNS eines Tunnels den Namen auflöst, der Datenverkehr aber über einen anderen Tunnel oder am VPN vorbei läuft. Bei DNS-Überlagerungen (zwei VPNs, bei denen der DNS des „überzähligen“ Clients an erster Stelle in der Resolver-Reihenfolge steht, z. B. wenn Pritunl/OpenVPN `8.8.8.8` über NGate-Split-DNS schiebt) ermittelt das Skript, welcher Resolver die Domain tatsächlich bedient und zu welchem Tunnel er gehört. Im Abschnitt `TUNNEL_ARBITRATION` und im Konsolenblock „Tunnel und Proxys“ erhält jeder Client eine klare Rolle: **behalten** (über ihn wird die Domain aufgelöst und geroutet), **stört** (fängt DNS, Route oder Browser-Traffic ab — mit Grund und Client-spezifischem Lösungsvorschlag) oder **hat keinen Einfluss**.

## Ordnerzugriff und Datenschutz

**Was gelesen wird.** Das Skript sammelt umfangreiche Systeminformationen: Netzwerkeinstellungen, Dienste, Prozesse, Firewall-Regeln und Systemprotokolle. In Schritt `7/12` sucht es in `~/Library` **ausschließlich anhand von Ordnernamen** nach Konfigurationen von VPN-/Proxy-Apps — Dateiinhalte werden nicht gelesen, Apple-Systemordner (`com.apple.*`) sowie Ordner mit persönlichen Daten (Kontakte, Kalender, Mail usw.) werden übersprungen.

**Wenn macOS den Zugriff auf einen Ordner verweigert.** Einige Ordner in `~/Library` (z. B. `Application Support/FileProvider`, `Caches/CloudKit`) sperrt macOS ohne Rückfrage — sie lassen sich nur über den „Festplattenvollzugriff“ öffnen. In diesem Fall geht das Skript wie folgt vor:

1. Es listet die nicht zugänglichen Ordner auf und fragt, ob Zugriff gewährt werden soll.
2. Es öffnet „Systemeinstellungen → Datenschutz & Sicherheit → Festplattenvollzugriff“.
3. Es bittet Sie, `Terminal` zu aktivieren (falls es nicht in der Liste steht: `+` → Programme → Dienstprogramme → Terminal) und Enter zu drücken.
4. Es wiederholt die Suche.
5. Am Ende erinnert es daran, den „Festplattenvollzugriff“ für Terminal wieder auszuschalten — er wird nur während der Ausführung des Skripts benötigt (Systemeinstellungen → Datenschutz & Sicherheit → Festplattenvollzugriff).

> [!TIP]
> Wenn macOS anbietet, Terminal zu beenden, wählen Sie **„Später“** — andernfalls wird die Diagnose abgebrochen. Falls der Zugriff nicht sofort wirksam wird, starten Sie Terminal neu und führen Sie die Diagnose erneut aus.

Das Gewähren des Zugriffs ist optional: Die Diagnose läuft weiter, und Schritt `7/12` wird in der Konsole sowie im Bericht als unvollständig markiert (`APP_CONFIG_SCAN_ACCESS` und Block „BERICHT UNVOLLSTÄNDIG“). Zuvor an Terminal erteilte Berechtigungen lassen sich mit `tccutil reset All com.apple.Terminal` zurücksetzen.

**Externe Anfragen.** Standardmäßig kontaktiert das Skript die öffentlichen DNS-/HTTPS-Dienste von Cloudflare (`1.1.1.1`, `cloudflare-dns.com`) und Google (`8.8.8.8`, `dns.google`) für unabhängige Auflösungsprüfungen sowie russische (`yandex.ru`, `2ip.ru`, `ip.beget.ru`, `ip.mail.ru`) und globale (`1.1.1.1`, `api.ipify.org`, `ifconfig.me`, `icanhazip.com`) Dienste zur Ermittlung der externen IP-Adresse (direkt und über den System-Proxy). Dies lässt sich mit `--no-external-dns` deaktivieren.

## Voraussetzungen

| Komponente | | Hinweis |
| --- | --- | --- |
| macOS | erforderlich | getestet auf macOS Tahoe 26 |
| `bash` | erforderlich | das systemeigene `/bin/bash` 3.2 reicht aus |
| `sudo` | erforderlich | einige Prüfungen benötigen Administratorrechte |
| `dig` | empfohlen | ohne `dig` wird `nslookup` verwendet |
| `python3` | optional | für kyrillische (IDN-)Domains |
| `brew` | optional | das Skript kann es nach Bestätigung selbst installieren |

## Flags

Ohne Flags arbeitet das Skript interaktiv. Für die Automatisierung:

```bash
./macos-dns-test.sh --domain=example.com --yes --output=/tmp/report.txt
```

| Flag | Zweck |
| --- | --- |
| `--domain=<host>` | nicht nach der Domain fragen |
| `--yes` | alle Rückfragen mit „Ja“ beantworten (einschließlich Installation von Homebrew/python3) und Fragen zum Ordnerzugriff überspringen |
| `--output=<path>` | Pfad zur Berichtsdatei statt `./<user>_<host>_dns_diag_<ts>.txt` |
| `--no-external-dns` | keine externen DNS-/DoH-Server (Cloudflare, Google) und keine externen IP-Dienste kontaktieren |
| `--no-open` | den Finder nach Abschluss nicht mit dem Bericht öffnen |
| `--verify-integrity` | vor dem Start die SHA-256-Prüfsumme des Skripts mit `checksums.txt` abgleichen (nur bei lokalem Klon, siehe unten) |

Umgebungsvariablen: `DNS_DIAG_LANG=ru|en|zh|tr|es|de` erzwingt die Sprache der Benutzeroberfläche; `NO_COLOR=1` deaktiviert Farben; `DNS_DIAG_BG=dark|light` legt den Terminal-Hintergrund fest, falls die automatische Erkennung fehlschlägt (auf dunklem Hintergrund werden Hinweise in hellem Weiß dargestellt). Ohne interaktives Terminal sowie in CI-Umgebungen fragt das Skript nicht nach Ordnerzugriff, deaktiviert Farben/Animationen und öffnet nicht den Finder.

## Mitwirken

<details>
<summary>Tests, Linting, CI, Git-Hooks und Integritätsprüfung</summary>

### Tests und Linting

Die Tests nutzen [bats-core](https://github.com/bats-core/bats-core) und liegen in `tests/`. Standardmäßig laufen sie mit der russischen Oberfläche (`DNS_DIAG_LANG=ru` wird in `tests/lib/extract.bash` gesetzt); die Mehrsprachigkeit prüft `i18n.bats`. Die Tests extrahieren Funktionen direkt aus `macos-dns-test.sh` (`tests/lib/extract.bash`), sodass stets der aktuelle Code geprüft wird.

```bash
brew install bats-core shellcheck bash
shellcheck -S warning macos-dns-test.sh scripts/*.sh
bats tests/*.bats
```

> [!NOTE]
> Unter dem systemeigenen `/bin/bash` 3.2 findet `bats` keine Tests mit kyrillischen Zeichen im Namen (`bats: unknown test name`); daher muss `bats` selbst mit `bash` aus Homebrew ausgeführt werden. Der vollständige Skriptdurchlauf in `cli_flags.bats` läuft dennoch unter `/bin/bash` — genau wie bei den Nutzern.

| Datei | Prüfbereich |
| --- | --- |
| `cli_flags.bats` | Flags und vollständiger nicht-interaktiver Skriptdurchlauf |
| `hypotheses.bats` | Hypothesen-Engine und Konfidenzstufen |
| `split_dns.bats` | `NXDOMAIN` vom lokalen DNS bei Split-DNS über VPN |
| `external_consistency.bats` | Abgleich zwischen externen und System-Resolvern |
| `device_ips.bats` | Zustimmung zur Berichtserstellung, Auswertung lokaler IPv4/IPv6 + APIPA, externe IPs (russischer und globaler Pool, Proxy) |
| `dpi_bypass.bats` | PF-Umleitungen in Ankern und Signaturen von DPI-Umgehungen |
| `app_config_scan.bats` | Konfigurationssuche in Schritt 7, unzugängliche Ordner und Zugriffsanfrage |
| `regex_regression.bats` | Auswertung von `scutil --dns` |
| `report_capture.bats` | `tcpdump` hängt nach dem Timeout keine weiteren Pakete an den Bericht an |
| `spinner.bats` | Spinner hängt nicht und erzeugt keine Warnungen unter bash 3.2 |
| `reveal_report.bats` | Öffnen des Finders mit dem Bericht und Fälle, in denen dies unterbleiben muss |
| `detail_color.bats` | Auswahl der Hinweisfarbe anhand des Terminal-Hintergrunds |
| `i18n.bats` | Sprachauswahl, übersetzte Hilfe und fehlende unübersetzte Strings |

CI (`.github/workflows/ci.yml`) führt ShellCheck und alle Tests bei jedem Push und Pull Request auf `macos-latest` aus. Alle benutzersichtbaren Zeichenketten laufen über die Übersetzungsfunktionen; `i18n.bats` schlägt fehl, wenn ein String unübersetzt bleibt.

### Git-Hooks und Integritätsprüfung

```bash
./scripts/install-git-hooks.sh
```

Der Hook `.githooks/pre-commit` aktualisiert beim Commit von `macos-dns-test.sh` automatisch das Datum in `# Last Modified:` sowie `SCRIPT_VERSION` und berechnet `checksums.txt` neu.

`--verify-integrity` bildet den SHA-256-Hash des Skripts und vergleicht ihn mit `checksums.txt` — das schützt einen lokalen Klon vor versehentlicher Beschädigung. Das Flag funktioniert nur, wenn `scripts/integrity-lib.sh` neben dem Skript liegt (also nicht beim direkten Ausführen per `curl`). Zum Schutz vor Manipulation beim Herunterladen unterstützt `integrity-lib.sh` Signaturen mit `minisign` (`VERIFY_MODE=strict` + `DNS_DIAG_MINISIGN_PUBKEY`), im Repository sind derzeit jedoch noch keine Signaturschlüssel hinterlegt.

</details>

## Lizenz

MIT — siehe [`LICENSE`](../LICENSE).
