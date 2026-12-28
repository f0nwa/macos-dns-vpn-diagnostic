#!/usr/bin/env python3
"""Встраивает словари переводов из locales/*.tsv в macos-dns-test.sh.

Использование:
  python3 scripts/build-i18n.py          # обновить блок в macos-dns-test.sh
  python3 scripts/build-i18n.py --check  # проверить актуальность и покрытие без записи
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "macos-dns-test.sh"
LOCALES_DIR = ROOT / "locales"
LANGS = ("en", "ru", "zh", "tr", "es", "de")
BEGIN_MARKER = "# >>> I18N_CATALOG_BEGIN"
END_MARKER = "# <<< I18N_CATALOG_END"


def load_tsv(lang: str) -> dict[str, str]:
    path = LOCALES_DIR / f"{lang}.tsv"
    if not path.is_file():
        raise SystemExit(f"[i18n] не найден файл {path}")
    data: dict[str, str] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        parts = raw.split("\t")
        if len(parts) != 2:
            raise SystemExit(f"[i18n] {path}:{lineno}: ожидается ровно 1 табуляция, получено {len(parts) - 1}")
        key, val = parts
        if key in data:
            raise SystemExit(f"[i18n] {path}:{lineno}: дубликат ключа {key}")
        data[key] = val
    return data


def count_placeholders(tpl: str) -> int:
    # Убираем экранированные %%, затем считаем %s
    cleaned = tpl.replace("%%", "")
    return cleaned.count("%s")


def bash_single_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def build_block(catalogs: dict[str, dict[str, str]]) -> str:
    lines = [
        BEGIN_MARKER,
        "# Автосгенерировано scripts/build-i18n.py из locales/*.tsv. Не редактируйте вручную.",
    ]
    for lang in LANGS:
        lines.append("# shellcheck disable=SC2088")
        lines.append(f"i18n_{lang}() {{")
        lines.append('  case "$1" in')
        for key, val in catalogs[lang].items():
            lines.append(f"    {key}) I18N_TPL={bash_single_quote(val)} ;;")
        lines.append('    *) I18N_TPL="" ;;')
        lines.append("  esac")
        lines.append("}")
    lines.extend([
        "i18n_lookup() {",
        '  local lang="$1" key="$2"',
        '  I18N_TPL=""',
        '  case "$lang" in',
    ])
    for lang in LANGS:
        if lang == "en":
            continue
        lines.append(f'    {lang}) i18n_{lang} "$key" ;;')
    lines.extend([
        '    *) i18n_en "$key" ;;',
        "  esac",
        '  if [ -z "$I18N_TPL" ]; then',
        '    i18n_en "$key"',
        "  fi",
        "}",
        END_MARKER,
    ])
    return "\n".join(lines)


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    catalogs = {lang: load_tsv(lang) for lang in LANGS}
    base_keys = list(catalogs["en"].keys())
    base_set = set(base_keys)

    # Проверяем покрытие и совпадение числа плейсхолдеров %s
    for lang in LANGS:
        if lang == "en":
            continue
        lang_set = set(catalogs[lang].keys())
        missing = sorted(base_set - lang_set)
        extra = sorted(lang_set - base_set)
        if missing:
            raise SystemExit(f"[i18n] в locales/{lang}.tsv отсутствуют ключи: {', '.join(missing[:10])}")
        if extra:
            raise SystemExit(f"[i18n] в locales/{lang}.tsv лишние ключи: {', '.join(extra[:10])}")
        for key in base_keys:
            c_en = count_placeholders(catalogs["en"][key])
            c_la = count_placeholders(catalogs[lang][key])
            if c_en != c_la:
                raise SystemExit(
                    f"[i18n] {lang}:{key}: число %s ({c_la}) не совпадает с en ({c_en})"
                )

    text = SCRIPT.read_text(encoding="utf-8")

    # Проверяем, что все ключи txm из скрипта присутствуют в locales/en.tsv
    used_keys = set(re.findall(r"\btxm\s+(m\d+)\b", text))
    missing_used = sorted(used_keys - base_set)
    if missing_used:
        raise SystemExit(f"[i18n] в скрипте используются неизвестные ключи txm: {', '.join(missing_used)}")

    block = build_block(catalogs)
    if BEGIN_MARKER not in text or END_MARKER not in text:
        raise SystemExit(f"[i18n] в {SCRIPT} не найдены маркеры {BEGIN_MARKER} / {END_MARKER}")

    start = text.index(BEGIN_MARKER)
    end = text.index(END_MARKER) + len(END_MARKER)
    new_text = text[:start] + block + text[end:]

    if check_only:
        if new_text != text:
            print("[i18n] встроенный каталог в macos-dns-test.sh устарел; запустите python3 scripts/build-i18n.py", file=sys.stderr)
            return 1
        print(f"[i18n] OK: {len(base_keys)} ключей × {len(LANGS)} языков, каталог синхронизирован")
        return 0

    SCRIPT.write_text(new_text, encoding="utf-8")
    print(f"[i18n] обновлён каталог в {SCRIPT.name}: {len(base_keys)} ключей × {len(LANGS)} языков")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
