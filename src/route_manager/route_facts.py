"""Allowlisted route metadata shared by local history and support bundles."""

from dataclasses import dataclass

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
        values["Готовность"] = "подтверждена" if self.ready else "нет отметки"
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
