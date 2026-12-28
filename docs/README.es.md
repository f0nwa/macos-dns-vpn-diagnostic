[Русский](../README.md) | [English](../README.md#english) | [中文](README.zh.md) | [Türkçe](README.tr.md) | **Español** | [Deutsch](README.de.md)

<p align="center">
  <img src="../assets/readme/hero.svg" width="100%" alt="macOS DNS/VPN diagnostic: una sola ejecución captura una instantánea de la red y muestra en qué capa (DNS, túnel, TLS…) falla el acceso a un dominio">
</p>

<p align="center">
  <a href="https://github.com/f0nwa/macos-dns-vpn-diagnostic/actions/workflows/ci.yml"><img src="https://github.com/f0nwa/macos-dns-vpn-diagnostic/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="#requisitos"><img src="https://img.shields.io/badge/platform-macOS-black.svg" alt="Platform: macOS"></a>
  <a href="../macos-dns-test.sh"><img src="https://img.shields.io/badge/shell-bash_3.2+-4EAA25.svg?logo=gnubash&logoColor=white" alt="Shell: Bash 3.2+"></a>
  <a href="../.github/workflows/ci.yml"><img src="https://img.shields.io/badge/linted-shellcheck-yellow.svg" alt="Linted with ShellCheck"></a>
</p>

**`macos-dns-test.sh`** es un script para diagnosticar problemas de DNS, VPN/proxy y filtrado de red en macOS. Captura una instantánea completa de la red, comprueba un dominio a lo largo de cada ruta de resolución y mediante una petición de extremo a extremo, y señala la causa más probable junto con la capa donde se interrumpe el acceso. El resultado es un informe de texto listo para enviar directamente a soporte técnico.

- [Inicio rápido](#inicio-rápido)
- [Qué obtendrás](#qué-obtendrás)
- [Cómo funciona](#cómo-funciona)
- [Acceso a carpetas y privacidad](#acceso-a-carpetas-y-privacidad)
- [Requisitos](#requisitos)
- [Flags](#flags)
- [Para colaboradores](#para-colaboradores)
- [Licencia](#licencia)

## Inicio rápido

```bash
DNS_DIAG_LANG=es bash <(curl -fsSL "https://raw.githubusercontent.com/f0nwa/macos-dns-vpn-diagnostic/main/macos-dns-test.sh")
```

<details>
<summary>Descargar y revisar primero, ejecutar después</summary>

```bash
curl -fL "https://raw.githubusercontent.com/f0nwa/macos-dns-vpn-diagnostic/main/macos-dns-test.sh" -o /tmp/macos-dns-test.sh
DNS_DIAG_LANG=es bash /tmp/macos-dns-test.sh
```

Desde un clon local: `./macos-dns-test.sh`.

</details>

Qué ocurrirá durante la ejecución:

1. El script te pedirá el dominio que deseas comprobar (en alfabeto latino o cirílico, con el formato `name.zone`).
2. Explicará por qué se necesita la contraseña de administrador (los caracteres no se muestran al escribir; es normal) y la solicitará: algunas comprobaciones requieren `sudo`.
3. Para dominios en cirílico (IDN) se necesita `python3`. Si no está instalado, el script ofrecerá instalar `Homebrew + python3` o introducir manualmente el formato punycode.
4. En el paso `7/12`, macOS puede denegar el acceso a algunas carpetas de `~/Library`. En ese caso, el script las listará y te ofrecerá conceder acceso — consulta [Acceso a carpetas y privacidad](#acceso-a-carpetas-y-privacidad).
5. Al finalizar, mostrará un bloque con el resultado de la comprobación (veredicto, posibles problemas, notas), la ruta del informe y abrirá Finder con el archivo seleccionado, listo para arrastrarlo a un chat o correo electrónico.
6. Si concediste «Acceso total al disco» a la terminal durante esta ejecución, el script te recordará volver a desactivarlo.

El idioma de la interfaz y del informe se selecciona automáticamente según el idioma de macOS (`ru`, `en`, `zh`, `tr`, `es`, `de`). Para forzar uno, antepón `DNS_DIAG_LANG=es` (o cualquier valor de `DNS_DIAG_LANG=ru|en|zh|tr|es|de`) antes del comando de ejecución.

> [!WARNING]
> **Revisa el informe antes de enviarlo**: contiene direcciones IP locales y externas, nombres de host, rutas y fragmentos de registros del sistema. Antes de recopilar datos, el script muestra la lista de información que va a recoger y solicita consentimiento para crear el informe (con `--yes` se confirma automáticamente).

## Qué obtendrás

Un informe `<user>_<host>_dns_diag_<YYYYMMDD_HHMMSS>.txt` en la carpeta actual. Conviene empezar a leer por las secciones de resumen (los valores siguientes son un ejemplo):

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
HUMAN_STATUS=PRUEBA SUPERADA PARCIALMENTE: el host es accesible, pero el certificado TLS no superó la verificación de confianza

>> EXEC_SUMMARY
1. [HIGH/70] TLS certificate untrusted (layer=tls)
   evidence: connect ok, tls handshake fail
   next: comprobar el certificado del proxy o filtro que intercepta el tráfico
```

A continuación aparecen `DNS_ONLY_RESULT` (resultado por cada servidor DNS), `EVIDENCE_MATRIX` (todas las hipótesis con pruebas, nivel de confianza y siguiente comprobación recomendada), las posibles causas de los problemas de DNS y una sección informativa («Para tu información») con elementos que parecen sospechosos pero no constituyen un fallo (por ejemplo, un `NXDOMAIN` de un DNS local al usar split-DNS a través de una VPN). Si alguna comprobación no pudo completarse, al final del informe figurará el bloque **INFORME INCOMPLETO** con la explicación correspondiente.

## Cómo funciona

<p align="center">
  <img src="../assets/readme/how-it-works.svg" width="100%" alt="Cuatro fases: instantánea del sistema (pasos 1–10), servidores DNS y rutas (paso 11), rutas VPN, resolutores externos y petición e2e (paso 12), veredicto e informe">
</p>

**Instantánea del sistema (pasos 1–10).** Configuración de DNS y proxy (`scutil`, `networksetup`), firewall PF con todos sus anclajes (anchors), extensiones de red y procesos de VPN/proxy, servicios `launchd`, puertos locales en escucha, una captura breve de tráfico DNS y registros de `mDNSResponder`/NetworkExtension.

**Servidores DNS y rutas (paso 11).** El dominio se comprueba a través de cada servidor DNS detectado (`scutil`, `networksetup`, `/etc/resolv.conf`, configuración DHCP) y mediante el resolutor del sistema. Se registran la ruta por defecto, la tabla de enrutamiento y las interfaces `utun`.

**Rutas VPN, resolutores externos y petición e2e (paso 12).** El dominio se comprueba mediante los resolutores asociados (*scoped*) de cada interfaz, incluidas las VPN (`utun`), teniendo en cuenta `/etc/resolver` y `/etc/hosts`. Después se consulta a los resolutores independientes de Cloudflare y Google (UDP-53, TCP-53 y DoH) y se comparan sus respuestas con las del sistema. Así queda claro si el DNS está roto o manipulado localmente, si el dominio está bloqueado desde el exterior o si solo se filtra el puerto 53. Por último, `curl` recorre toda la cadena: resolve → connect → TLS → HTTP.

**Veredicto.** Los hechos recopilados se consolidan en hipótesis con un nivel de confianza (HIGH/MED/LOW) por capa: resolutor, túnel, ruta, políticas de PF, interceptor de tráfico, TLS y red externa.

Qué detecta el script más allá de las comprobaciones habituales:

- **Desvíos de enrutamiento en PF.** Reglas `route-to`, `rdr` y `divert-to` en todos los anclajes, incluidos los anidados `com.apple/*`, que desvían el tráfico al margen de la tabla de rutas.
- **Herramientas de evasión de DPI.** ZapretMac (Flowseal), zapret (`tpws`/`dvtws`), SpoofDPI y ByeDPI (`ciadpi`) detectados mediante servicios, procesos, rutas de instalación y anclajes PF. El script distingue una herramienta en ejecución de una simplemente instalada e indica cómo detenerla. Síntoma típico: el DNS funciona bien, pero las conexiones a recursos detrás de la VPN se quedan colgadas hasta agotar el tiempo de espera porque el tráfico sale por Wi-Fi/Ethernet fuera del túnel.
- **Split-DNS.** Si el dominio solo resuelve a través de la VPN, el fallo de los demás servidores DNS no se marca como problema.
- **Superposición de túneles.** Cuando dos clientes funcionan a la vez —por ejemplo, Happ (xray) configura un proxy del sistema en `127.0.0.1:10809` mientras una VPN corporativa (NGate, AnyConnect…) levanta una interfaz `utun` con rutas hacia la red interna—, `ping`/`host` siguen la tabla de rutas y funcionan, pero los navegadores envían la petición al proxy del sistema y este la saca fuera de la VPN. El script identifica al propietario del proxy y de cada `utun`, repite la petición del navegador a través del proxy del sistema (`PROXY_E2E_RESULT`), la compara con la ruta directa e indica qué dominio añadir a las excepciones o a una regla `direct`. También detecta conflictos de rutas en los que el DNS de un túnel resuelve el nombre mientras el tráfico hacia la IP sale por otro túnel o fuera de la VPN. En superposiciones de DNS (dos VPN donde el DNS de la «extra» queda primero en el orden de resolutores, por ejemplo Pritunl/OpenVPN imponiendo `8.8.8.8` por encima del split-DNS de NGate), determina qué resolutor atiende realmente el dominio y a qué túnel pertenece. En la sección `TUNNEL_ARBITRATION` y en el bloque de consola sobre túneles y proxies, cada cliente recibe un rol: **mantener** (resuelve y enruta el dominio), **interfiere** (intercepta el DNS, la ruta o el tráfico del navegador, con el motivo y una solución específica para ese cliente) o **no afecta**.

## Acceso a carpetas y privacidad

**Qué se lee.** El script recopila abundante información del sistema: configuración de red, servicios, procesos, reglas del firewall y registros del sistema. En el paso `7/12` busca configuraciones de aplicaciones VPN/proxy en `~/Library` **solo por nombres de carpeta**: no lee el contenido de los archivos y omite las carpetas del sistema de Apple (`com.apple.*`) así como las de datos personales (Contactos, Calendarios, Correo, etc.).

**Si macOS deniega el acceso a una carpeta.** Algunas carpetas de `~/Library` (por ejemplo, `Application Support/FileProvider` o `Caches/CloudKit`) están restringidas por macOS sin mostrar ningún cuadro de diálogo y solo pueden abrirse mediante «Acceso total al disco». En ese caso el script:

1. lista las carpetas inaccesibles y pregunta si deseas conceder acceso;
2. abre «Ajustes del Sistema → Privacidad y seguridad → Acceso total al disco»;
3. te pide activar `Terminal` (si no aparece en la lista: «+» → Aplicaciones → Utilidades → Terminal) y pulsar Enter;
4. repite la búsqueda;
5. al terminar, recuerda desactivar «Acceso total al disco» para la terminal, ya que solo es necesario durante la ejecución del script (Ajustes del Sistema → Privacidad y seguridad → Acceso total al disco).

> [!TIP]
> Si macOS te propone cerrar Terminal, elige **«Más tarde»**; de lo contrario el diagnóstico se interrumpirá. Si el permiso no surte efecto de inmediato, el script te pedirá reiniciar Terminal y ejecutar el diagnóstico de nuevo.

Conceder acceso es opcional: el diagnóstico continuará y el paso `7/12` quedará marcado como incompleto en la consola y en el informe (`APP_CONFIG_SCAN_ACCESS` y bloque «INFORME INCOMPLETO»). Para restablecer los permisos concedidos anteriormente a Terminal: `tccutil reset All com.apple.Terminal`.

**Peticiones externas.** Por defecto, el script consulta los servicios públicos DNS/HTTPS de Cloudflare (`1.1.1.1`, `cloudflare-dns.com`) y Google (`8.8.8.8`, `dns.google`) para realizar comprobaciones independientes de resolución, así como servicios rusos (`yandex.ru`, `2ip.ru`, `ip.beget.ru`, `ip.mail.ru`) y globales (`1.1.1.1`, `api.ipify.org`, `ifconfig.me`, `icanhazip.com`) para determinar la dirección IP externa (directamente y a través del proxy del sistema). Se puede desactivar con `--no-external-dns`.

## Requisitos

| Componente | | Notas |
| --- | --- | --- |
| macOS | obligatorio | probado en macOS Tahoe 26 |
| `bash` | obligatorio | basta con `/bin/bash` 3.2 del sistema |
| `sudo` | obligatorio | algunas comprobaciones requieren permisos de administrador |
| `dig` | recomendado | sin él se utiliza `nslookup` |
| `python3` | opcional | para dominios en cirílico (IDN) |
| `brew` | opcional | el script puede instalarlo tras tu confirmación |

## Flags

Sin flags, el script funciona de forma interactiva. Para automatización:

```bash
./macos-dns-test.sh --domain=example.com --yes --output=/tmp/report.txt
```

| Flag | Propósito |
| --- | --- |
| `--domain=<host>` | no solicitar el dominio de forma interactiva |
| `--yes` | responder «sí» a todas las preguntas (incluida la instalación de Homebrew/python3) y omitir las preguntas de acceso a carpetas |
| `--output=<path>` | ruta del archivo de informe en lugar de `./<user>_<host>_dns_diag_<ts>.txt` |
| `--no-external-dns` | no contactar con DNS/DoH externos (Cloudflare, Google) ni con servicios de consulta de IP externa |
| `--no-open` | no abrir Finder con el informe al finalizar |
| `--verify-integrity` | verificar el sha256 del script contra `checksums.txt` antes de ejecutarlo (solo desde un clon local; ver más abajo) |

Variables de entorno: `DNS_DIAG_LANG=ru|en|zh|tr|es|de` fuerza el idioma de la interfaz (por ejemplo `DNS_DIAG_LANG=es`); `NO_COLOR=1` desactiva los colores; `DNS_DIAG_BG=dark|light` indica el fondo de la terminal si la detección automática falla (en fondos oscuros las pistas se muestran en blanco brillante). Sin terminal interactiva o en entornos de CI, el script no solicita acceso a carpetas, no abre Finder y desactiva colores y animaciones.

## Para colaboradores

<details>
<summary>Pruebas, linting, CI, git hooks y verificación de integridad</summary>

### Pruebas y linting

Las pruebas usan [bats-core](https://github.com/bats-core/bats-core) y están en `tests/`. Extraen las funciones directamente de `macos-dns-test.sh` (`tests/lib/extract.bash`), por lo que siempre evalúan el código actual. Se ejecutan con interfaz rusa (`DNS_DIAG_LANG=ru` definido en `tests/lib/extract.bash`), mientras que `i18n.bats` cubre los idiomas y comprueba que ninguna cadena quede sin traducir.

```bash
brew install bats-core shellcheck bash
shellcheck -S warning macos-dns-test.sh scripts/*.sh
bats tests/*.bats
```

> [!NOTE]
> Con el `/bin/bash` 3.2 del sistema, `bats` no encuentra las pruebas con caracteres cirílicos en el nombre (`bats: unknown test name`), por lo que debes ejecutar `bats` usando el `bash` instalado con Homebrew. Aun así, la ejecución completa del script en `cli_flags.bats` se lanza con `/bin/bash`, igual que en el equipo de los usuarios.

| Archivo | Qué comprueba |
| --- | --- |
| `cli_flags.bats` | flags y ejecución completa no interactiva del script |
| `hypotheses.bats` | motor de hipótesis y niveles de confianza |
| `split_dns.bats` | `NXDOMAIN` de un DNS local en escenarios de split-DNS por VPN |
| `external_consistency.bats` | comparación entre respuestas de resolutores externos y del sistema |
| `device_ips.bats` | consentimiento para el informe, análisis de IPv4/IPv6 locales + APIPA e IP externas (pools ruso y global, proxy) |
| `dpi_bypass.bats` | redirecciones PF en anclajes y firmas de herramientas de evasión de DPI |
| `app_config_scan.bats` | búsqueda de configuraciones en el paso 7, carpetas inaccesibles y solicitud de acceso |
| `regex_regression.bats` | análisis de la salida de `scutil --dns` |
| `report_capture.bats` | que `tcpdump` no siga escribiendo paquetes en el informe tras el timeout |
| `spinner.bats` | que el spinner no se bloquee ni emita advertencias en bash 3.2 |
| `reveal_report.bats` | apertura de Finder con el informe y casos en los que no debe abrirse |
| `detail_color.bats` | selección del color de pistas según el fondo de la terminal |
| `i18n.bats` | selección de idioma, ayuda traducida y ausencia de cadenas sin traducir |

CI (`.github/workflows/ci.yml`) ejecuta ShellCheck y todas las pruebas en `macos-latest` en cada push y PR.

### Git hooks y verificación de integridad

```bash
./scripts/install-git-hooks.sh
```

Al hacer commit de `macos-dns-test.sh`, el hook `.githooks/pre-commit` actualiza la fecha en `# Last Modified:` y en `SCRIPT_VERSION`, y recalcula `checksums.txt`.

`--verify-integrity` calcula el hash del script y lo compara con `checksums.txt`, protegiendo el clon local frente a corrupción accidental. Este flag solo funciona si `scripts/integrity-lib.sh` se encuentra junto al script (es decir, no al ejecutarlo directamente con `curl`). Para proteger contra alteraciones durante la descarga, `integrity-lib.sh` admite firmas `minisign` (`VERIFY_MODE=strict` + `DNS_DIAG_MINISIGN_PUBKEY`), aunque todavía no se han configurado claves de firma en el repositorio.

</details>

## Licencia

MIT — consulta [`LICENSE`](../LICENSE).
