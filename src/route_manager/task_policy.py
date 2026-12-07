"""Fixed per-workload choices shared by the editor and the privileged helper protocol."""

TASK_MODE = "@tasks"
TASK_LABEL = "Zapret FLURUX · по задачам"
METHODS = (
    "Прямое соединение",
    "Разделение TLS",
    "Перестановка TLS",
    "Разделение TLS + QUIC",
    "Перестановка TLS + QUIC",
)
ROLES = {
    "Видео YouTube": (*METHODS, "YouTube WS Disorder", "YouTube WS Disorder 2", "YouTube WS Fake"),
    "Изображения YouTube и Discord": METHODS,
    "Голос Discord": ("Прямое соединение", "Правило Discord Voice"),
    "Мои домены и IP": METHODS,
}
PRESETS = {
    "Видео и превью YouTube": "5100",
    "Голос Discord": "0010",
    "Изображения": "0100",
    "Мои сайты": "0001",
}
IPSETS = {
    "package": "Как в пакете",
    "none": "Без сетей издателя",
    "loaded": "Сети издателя",
    "any": "Все адреса",
}
DEFAULT_RULES = "5100"


def validate_rules(rules: str) -> str:
    """Validate four bounded selections before passing them to the engine."""
    if len(rules) != len(ROLES) or any(
        digit not in "01234567" or int(digit) >= len(choices)
        for digit, choices in zip(rules, ROLES.values())
    ):
        raise ValueError("Проверьте методы для четырёх задач.")
    return rules
