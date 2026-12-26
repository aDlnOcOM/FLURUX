"""Allowlisted route metadata shared by local history and support bundles."""

from dataclasses import dataclass

MAX_TUN_EVENTS = 16
TUN_EVENTS = {
    "tun_ipv4": "Не подтверждён маршрут IPv4",
    "tun_ipv6": "Не подтверждён маршрут IPv6",
    "tun_both": "Не подтверждены маршруты IPv4 и IPv6",
    "tun_replaced": "Windows сменила адаптер TOR",
    "tun_missing": "Адаптер TOR недоступен",
    "tun_stopped": "Помощник TOR завершился",
    "retry_1": "Повторная проверка 1 из 2",
    "retry_2": "Повторная проверка 2 из 2",
    "probe": "Проверка выхода через Tor Project",
    "discard": "Маршрут изменился во время проверки. Ответ не принят",
    "confirmed": "Оба маршрута и контрольный выход подтверждены",
    "recovered": "Оба маршрута и контрольный выход восстановлены",
}

TOR_PHASES = {
    "starting": "Запуск",
    "conn_pt": "Связь с транспортом",
    "conn_done_pt": "Транспорт готов",
    "conn_proxy": "Связь с прокси",
    "conn_done_proxy": "Прокси доступен",
    "conn": "Связь с узлом",
    "conn_done": "Узел доступен по TCP",
    "handshake": "Согласование TLS с узлом",
    "handshake_done": "Согласование TLS завершено",
    "onehop_create": "Связь с каталогом",
    "requesting_status": "Запрос списка узлов",
    "loading_status": "Загрузка списка узлов",
    "loading_keys": "Загрузка ключей",
    "requesting_descriptors": "Запрос данных узлов",
    "loading_descriptors": "Загрузка данных узлов",
    "enough_dirinfo": "Каталог готов",
    "ap_conn": "Связь с новым узлом",
    "ap_conn_done": "Новый узел доступен",
    "ap_handshake": "Согласование связи",
    "circuit_create": "Создание цепочки",
    "done": "Цепочка готова",
}
TOR_TLS_WAIT = {
    "conn_done": "TCP-соединение установлено. Tor ещё не подтвердил согласование TLS.",
    "handshake": "Tor начал согласование TLS с узлом. Завершение не подтверждено.",
}

ROUTES = {
    "tor": "Tor",
    "zapret": "Zapret",
    "flurux": "Zapret-FLURUX",
    "both": "Zapret + Tor",
    "cascade": "Каскад",
    "vpn": "Системный VPN",
    "mesh": "Mesh",
    "dns": "DNS",
    "browser": "Резервный браузер",
    "direct": "Прямое подключение",
}
PURPOSES = {
    "live": "Подключение",
    "temporary": "Временный тест",
    "active": "Тест активного маршрута",
    "check": "Проверка доступа",
    "adapter": "DNS адаптера",
    "restore": "Возврат DNS",
    "peers": "Список узлов",
    "ping": "Проверка узла",
    "select": "Выбор выхода",
    "disconnect": "Отключение выхода",
    "download": "Загрузка компонента",
    "profile": "Расширение браузера",
    "edge": "Отдельное окно Edge",
}
TRANSPORT = {
    "none": "—",
    "direct": "Прямое подключение",
    "snowflake": "Snowflake",
    "webtunnel": "WebTunnel",
    "obfs4": "obfs4",
    "socks": "SOCKS5",
}
FAMILY = {"none": "—", "both": "Авто", "ipv4": "IPv4", "ipv6": "IPv6", "split": "IPv4 и IPv6"}
OUTCOMES = {-1: "не измерено", 0: "сбой", 1: "успешно", 2: "частично"}
STOPS = {
    "none": "нет отметки",
    "request": "получен запрос",
    "end": "завершение работы",
    "error": "сбой",
}
CLEANUP = {
    "unknown": "нет подтверждения",
    "returned": "обработчик завершился",
    "confirmed": "браузер подтвердил снятие правила",
    "failed": "ошибка",
    "pending": "не подтверждена браузером",
}


@dataclass(frozen=True, slots=True)
class RouteFacts:
    """Keep only predefined options and bounded measurements for one operation."""

    purpose: str
    transport: str = "none"
    family: str = "none"
    bootstrap: int = -1
    ready: bool = False
    web: int = -1
    video: int = -1
    game: int = -1
    youtube: int = -1
    discord: int = -1
    voice: int = -1
    http3: int = -1
    stop: str = "none"
    cleanup: str = "unknown"
    failure: int = 0
    timeout: int = 0
    tor_steps: tuple[tuple[int, str, int], ...] = ()
    tun_events: tuple[tuple[str, int], ...] = ()

    def __post_init__(self) -> None:
        if (
            self.purpose not in PURPOSES
            or self.transport not in TRANSPORT
            or self.family not in FAMILY
            or self.stop not in STOPS
            or self.cleanup not in CLEANUP
            or type(self.ready) is not bool
            or type(self.bootstrap) is not int
            or not -1 <= self.bootstrap <= 100
            or type(self.failure) is not int
            or self.failure not in (0, *range(40, 50))
            or type(self.timeout) is not int
            or self.timeout not in (0, 35, 65, 90)
            or any(
                type(n) is not int or n not in OUTCOMES
                for n in (
                    self.web,
                    self.video,
                    self.game,
                    self.youtube,
                    self.discord,
                    self.voice,
                    self.http3,
                )
            )
        ):
            raise ValueError("Недопустимые данные маршрута.")
        last, previous_ms = -1, 0
        if not isinstance(self.tor_steps, tuple) or len(self.tor_steps) > 101:
            raise ValueError("Недопустимый список этапов Tor.")
        for percent, tag, ms in self.tor_steps:
            if (
                type(percent) is not int
                or not last < percent <= self.bootstrap
                or not isinstance(tag, str)
                or (tag and tag not in TOR_PHASES)
                or type(ms) is not int
                or not previous_ms <= ms <= 0xFFFFFFFF
            ):
                raise ValueError("Недопустимые данные этапа Tor.")
            last, previous_ms = percent, ms
        if self.tor_steps and last != self.bootstrap:
            raise ValueError("Последний этап Tor не совпал с прогрессом.")

        if not isinstance(self.tun_events, tuple) or len(self.tun_events) > MAX_TUN_EVENTS:
            raise ValueError("Недопустимый список событий TOR.")
        previous_ms = 0
        for event in self.tun_events:
            if (
                not isinstance(event, tuple)
                or len(event) != 2
                or type(event[0]) is not str
                or event[0] not in TUN_EVENTS
                or type(event[1]) is not int
                or not previous_ms <= event[1] <= 0xFFFFFFFF
            ):
                raise ValueError("Недопустимое событие маршрутизации TOR.")
            previous_ms = event[1]

    def fields(self) -> dict[str, str]:
        """Present observed results separately from the process state."""
        values = {"Сценарий": PURPOSES[self.purpose]}
        if self.transport != "none":
            values["Транспорт"] = TRANSPORT[self.transport]
        if self.family != "none":
            values["Сеть"] = FAMILY[self.family]
        if self.timeout:
            values["Ожидание"] = f"{self.timeout} с" + (
                " без прогресса" if self.timeout == 90 else " с запуска"
            )
        if self.bootstrap >= 0:
            values["Прогресс Tor"] = f"{self.bootstrap} %"
        if self.tor_steps:
            _, tag, ms = self.tor_steps[-1]
            values["Последнее изменение Tor"] = f"+{ms} мс · {TOR_PHASES.get(tag, 'Подключение')}"
        values["Готовность"] = "подтверждена" if self.ready else "нет отметки"
        if self.tun_events:
            event, ms = self.tun_events[-1]
            values["Маршрут Windows"] = f"+{ms} мс · {TUN_EVENTS[event]}"
            if not self.ready:
                values["Готовность"] = "не подтверждена"
        values.update(
            {"WEB": OUTCOMES[self.web], "VIDEO": OUTCOMES[self.video], "GAME": OUTCOMES[self.game]}
        )
        for label, value in (
            ("Сайт YouTube", self.youtube),
            ("Сайт Discord", self.discord),
            ("Голос STUN", self.voice),
            ("HTTP/3", self.http3),
        ):
            if value >= 0:
                values[label] = OUTCOMES[value]
        values["Остановка"] = STOPS[self.stop]
        values["Очистка"] = CLEANUP[self.cleanup]
        return values
