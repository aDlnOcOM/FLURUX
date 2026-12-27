"""Inspect a single TOR draft without network requests, logging or profile writes."""

import ipaddress
from bisect import bisect_right
from dataclasses import dataclass
from functools import cache
from pathlib import PureWindowsPath
from string import ascii_lowercase, ascii_uppercase

from route_manager.tor_scope import MAX_POLICY, RU_DOMAINS, Rule, Targets, TorScope, ru_networks

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network
type Intervals = tuple[tuple[int, int], ...]
_ASCII_LOWER = str.maketrans(ascii_uppercase, ascii_lowercase)
_RU_SUFFIXES = frozenset(RU_DOMAINS)


@dataclass(frozen=True, slots=True)
class Finding:
    """Describe one issue at a specific point in a draft."""

    rule: Rule
    category: str
    title: str
    explanation: str

    @property
    def caption(self) -> str:
        """Build a compact selection label for either editor."""
        field = "EXE" if self.rule.kind == "program" else "Адрес"
        return f"{field} · {self.rule.line}:{self.rule.column}   {self.title}"


@dataclass(frozen=True, slots=True)
class Audit:
    """Keep draft-only findings and a reversible duplicate removal proposal."""

    source: Targets
    count: int
    findings: tuple[Finding, ...]

    def cleaned(self) -> Targets:
        """Remove only repeated tokens, preserving comments, line endings and other rules."""
        programs: set[int] = set()
        addresses: dict[int, set[int]] = {}
        for finding in self.findings:
            if finding.category != "Повторы":
                continue
            rule = finding.rule
            if rule.kind == "program":
                programs.add(rule.line)
            else:
                addresses.setdefault(rule.line, set()).add(rule.column)
        kept = "".join(
            line
            for number, line in enumerate(self.source.programs.splitlines(keepends=True), 1)
            if number not in programs
        )
        lines = self.source.sites.splitlines(keepends=True)
        per_line: dict[int, list[Rule]] = {}
        for token in self.source.rules():
            if token.kind != "program" and token.line in addresses:
                per_line.setdefault(token.line, []).append(token)
        for number, columns in addresses.items():
            lines[number - 1] = _clean_line(lines[number - 1], columns, per_line[number])
        return Targets(kept, "".join(lines))


def _clean_line(line: str, columns: set[int], tokens: list[Rule]) -> str:
    # Retain separators between survivors. A trailing comment stays on its own line
    # when all the tokens in front of it were duplicates.
    first = tokens[0]
    prefix = line[: first.column - 1]
    end = tokens[-1].column - 1 + len(tokens[-1].raw)
    tail = line[end:]
    result: list[str] = []
    last = first.column - 1
    for token in tokens:
        start = token.column - 1
        if token.column not in columns:
            if result:
                result.append(line[last:start])
            result.append(token.raw)
        last = start + len(token.raw)
    if not result:
        return prefix + tail[tail.index("#") :] if "#" in tail else ""
    return prefix + "".join(result) + tail


@cache
def _ru_intervals(version: int) -> Intervals:
    # Cache only the built-in public snapshot. Merge adjacent and overlapping ranges.
    ranges = sorted(
        (int(net.network_address), int(net.broadcast_address))
        for net in map(ipaddress.ip_network, ru_networks())
        if net.version == version
    )
    result: list[tuple[int, int]] = []
    for lo, hi in ranges:
        if result and lo <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(result[-1][1], hi))
        else:
            result.append((lo, hi))
    return tuple(result)


def _network_overlap(net: Network, ranges: Intervals) -> str:
    start, end = int(net.network_address), int(net.broadcast_address)
    pos = bisect_right(ranges, (start, 1 << 128))
    if pos and ranges[pos - 1][1] >= end:
        return "full"
    if (pos and ranges[pos - 1][1] >= start) or (pos < len(ranges) and ranges[pos][0] <= end):
        return "partial"
    return ""


def _domains(rules: dict[str, Rule], builtin: bool) -> list[Finding]:
    result: list[Finding] = []
    for name, rule in rules.items():
        labels = name.split(".")
        for i in range(1, len(labels)):
            parent = rules.get(".".join(labels[i:]))
            if parent:
                result.append(
                    Finding(
                        rule,
                        "Перекрытия",
                        "Входит в другой домен",
                        f"Строка {parent.line} уже включает этот домен и его поддомены.",
                    )
                )
                break
        if builtin:
            match = next(
                (
                    ".".join(labels[i:])
                    for i in range(len(labels))
                    if ".".join(labels[i:]) in _RU_SUFFIXES
                ),
                None,
            )
            if match:
                result.append(
                    Finding(
                        rule,
                        "Перекрытия",
                        "Входит в домены РФ",
                        f"Встроенное правило «{match}» уже направляет этот домен напрямую. Удаление только вашей записи не изменит путь.",
                    )
                )
        if rule.raw.startswith("*."):
            result.append(
                Finding(
                    rule,
                    "Охват",
                    "Включён основной домен",
                    "Программа убирает префикс *. Правило действует и на основной домен, и на все его поддомены.",
                )
            )
    return result


def _networks(rules: dict[str, Rule], builtin: bool) -> list[Finding]:
    result: list[Finding] = []
    ordered = sorted(
        (ipaddress.ip_network(value) for value in rules),
        key=lambda net: (net.version, int(net.network_address), net.prefixlen),
    )
    covered = {4: 0, 6: 0}
    parent: Network | None = None
    for net in ordered:
        rule = rules[str(net)]
        if (
            parent
            and net.version == parent.version
            and int(net.broadcast_address) <= int(parent.broadcast_address)
        ):
            result.append(
                Finding(
                    rule,
                    "Перекрытия",
                    "Входит в другую сеть",
                    f"Сеть в строке {rules[str(parent)].line} уже включает этот адрес или диапазон.",
                )
            )
        else:
            parent = net
            covered[net.version] += net.num_addresses
            if covered[net.version] == 1 << net.max_prefixlen:
                result.append(
                    Finding(
                        rule,
                        "Охват",
                        f"Весь IPv{net.version}",
                        "Вместе записи списка охватывают все адреса этой версии IP. Проверьте, нужен ли такой широкий маршрут.",
                    )
                )
        if builtin:
            overlap = _network_overlap(net, _ru_intervals(net.version))
            if overlap == "full":
                result.append(
                    Finding(
                        rule,
                        "Перекрытия",
                        "Входит в сети РФ",
                        "Встроенный список уже направляет весь диапазон напрямую. Удаление только вашей записи не изменит путь.",
                    )
                )
            elif overlap == "partial":
                result.append(
                    Finding(
                        rule,
                        "Перекрытия",
                        "Частично входит в сети РФ",
                        "Часть диапазона уже входит в сети РФ. Ваше исключение добавляет прямой доступ для остальных адресов.",
                    )
                )
        if net.prefixlen <= (16 if net.version == 4 else 48):
            count = (
                f"{net.num_addresses:,}".replace(",", " ")
                if net.version == 4
                else f"2^{128 - net.prefixlen}"
            )
            result.append(
                Finding(
                    rule,
                    "Охват",
                    "Широкая сеть",
                    f"Правило охватывает {count} адресов IPv{net.version}. Проверьте длину префикса. Если нужен один адрес, укажите его без маски.",
                )
            )
    return result


def audit(scope: TorScope) -> Audit:
    """Inspect the selected draft, including invalid rows that cannot be saved."""
    if scope.mode not in ("include", "exclude"):
        raise ValueError("Выберите режим со списком программ и адресов.")
    if len(scope.encode().encode()) > MAX_POLICY:
        raise ValueError("Сократите списки маршрутизации Tor до 48 КБ.")
    exclude = scope.mode == "exclude"
    target = scope.exclude if exclude else scope.include
    findings: list[Finding] = []
    groups: dict[str, dict[str, Rule]] = {"program": {}, "domain": {}, "network": {}}
    count = 0
    programs = 0
    for rule in target.rules():
        count += 1
        if rule.kind == "program":
            programs += 1
            if programs == 257:
                findings.append(
                    Finding(
                        rule,
                        "Ошибки",
                        "Превышен лимит программ",
                        "В одном списке может быть до 256 программ. Уберите повторы или сократите список.",
                    )
                )
        if not rule.value:
            findings.append(Finding(rule, "Ошибки", "Ошибка ввода", rule.error))
            continue
        values = groups[rule.kind]
        # ASCII case is insignificant for Windows executable regexes. Do not
        # collapse non-ASCII spelling variants with multi-character case folds.
        key = rule.value.translate(_ASCII_LOWER) if rule.kind == "program" else rule.value
        if original := values.get(key):
            findings.append(
                Finding(
                    rule,
                    "Повторы",
                    "Повтор записи",
                    f"Эта запись уже есть в строке {original.line}, позиция {original.column}. При очистке первая запись останется.",
                )
            )
        else:
            values[key] = rule
    if not count and not exclude:
        findings.append(
            Finding(
                Rule("domain", 1, 1, "", ""),
                "Ошибки",
                "Список пуст",
                "Добавьте программу, домен или IP для режима «Только выбранные».",
            )
        )
    for path, rule in groups["program"].items():
        if "\\" not in path:
            findings.append(
                Finding(
                    rule,
                    "Охват",
                    "Любая папка",
                    "Правило действует на все программы с этим именем. Укажите полный путь, если нужен только один файл.",
                )
            )
        elif name := groups["program"].get(PureWindowsPath(path).name):
            findings.append(
                Finding(
                    rule,
                    "Перекрытия",
                    "Имя уже охватывает путь",
                    f"Строка {name.line} действует на это имя в любой папке. Для ограничения одним файлом оставьте только полный путь.",
                )
            )
    findings.extend(_domains(groups["domain"], exclude and scope.ru_domains))
    findings.extend(_networks(groups["network"], exclude and scope.ru_ips))
    order = ("Ошибки", "Охват", "Перекрытия", "Повторы")
    findings.sort(
        key=lambda f: (
            order.index(f.category),
            f.rule.kind != "program",
            f.rule.line,
            f.rule.column,
        )
    )
    return Audit(target, count, tuple(findings))
