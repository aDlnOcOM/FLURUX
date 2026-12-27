"""Compare the running session with the next dashboard connection, without user data."""

from route_manager.config import TRANSPORTS, Settings
from route_manager.countries import REGIONS
from route_manager.flurux_policy import CHOICES, MODE, PRESETS, Policy
from route_manager.simple_mode import ROUTES, SimpleOptions
from route_manager.tor_compare import RoutePlan
from route_manager.tor_scope import SCOPES
from route_manager.tor_video import PRIORITIES, PROFILES


def _switch(value: bool) -> str:
    return "Вкл." if value else "Выкл."


def _services(policy: Policy) -> dict[str, str]:
    enabled = [
        name
        for name, active in (
            ("YouTube", policy.youtube),
            ("Discord", policy.discord),
            ("Мои списки", policy.custom),
        )
        if active
    ]
    profile = next(
        (
            name
            for name, preset in PRESETS.items()
            if preset == (policy.method, policy.tcp_limit, policy.udp_limit)
        ),
        CHOICES[policy.method],
    )
    values = {"Сервисы": " и ".join(enabled) or "Нет", "Профиль": profile}
    if policy.youtube and policy.youtube_method:
        values["Метод YouTube"] = CHOICES[policy.youtube_method]
    if policy.discord:
        values["Голос Discord"] = _switch(policy.voice)
    if policy.web:
        values["QUIC"] = _switch(policy.quic)
    values["Автоповтор"] = _switch(policy.watch)
    if policy.method == "auto":
        values["Запоминать метод"] = _switch(policy.remember)
    return values


def _tor(plan: RoutePlan, region: str, transport: str) -> dict[str, str]:
    values = {
        "Выбор страны": REGIONS.get(region, "Нет данных"),
        "Транспорт TOR": TRANSPORTS.get(transport, "Нет данных"),
        "Область TOR": SCOPES[plan.scope.mode],
        "Пути TOR": plan.video.paths_label,
        "Профиль TOR": PROFILES[plan.video.profile],
    }
    if plan.video.conflux != "0":
        values["Приоритет"] = PRIORITIES[plan.video.priority]
    if plan.scope.mode != "local":
        values["Повторная проверка"] = _switch(plan.recheck)
    if plan.scope.mode == "exclude":
        values["Домены РФ"] = _switch(plan.scope.ru_domains)
        values["Сети РФ"] = _switch(plan.scope.ru_ips)
    return values


def compare_connection(
    running: Settings,
    current: RoutePlan,
    region: str,
    options: SimpleOptions,
    planned: RoutePlan,
    next_region: str,
    saved_transport: str,
    *,
    invalid_scope: bool = False,
) -> list[dict[str, str]]:
    """Compare dashboard choices, never reporting selected options as verified connectivity."""
    route = ROUTES.get(running.mode, "Tor через WebTunnel")
    if running.flow_profile != MODE:
        route = {"both": "Zapret + Tor", "zapret": "Zapret"}.get(running.mode, route)
    left = {"Маршрут": route}
    right = {"Маршрут": ROUTES[options.route]}
    if running.mode != "zapret":
        left.update(_tor(current, region, running.transport))
    if options.route != "zapret":
        transport = saved_transport if options.bridge == "saved" else options.bridge
        right.update(_tor(planned, next_region, transport))
        if invalid_scope and options.route == "tor":
            right["Область TOR"] = "Проверьте настройки TOR"
    if running.mode != "zapret" and options.route != "zapret" and not invalid_scope:
        # Compare the contents locally. Never send paths, addresses or hashes to the dashboard.
        for name, old, new in (
            ("Программы", current.targets.programs, planned.targets.programs),
            ("Сайты и сети", current.targets.sites, planned.targets.sites),
        ):
            if old != new:
                left[name] = "Текущий список" if old else "Нет"
                right[name] = "Новый список" if new else "Нет"
    if running.mode in ("zapret", "both") and running.flow_profile == MODE:
        left.update(_services(Policy.read(running.flurux_options)))
    if options.route != "tor":
        right.update(_services(options.policy()))
    return [
        {"name": key, "current": left.get(key, "—"), "planned": right.get(key, "—")}
        for key in left | right
    ]
