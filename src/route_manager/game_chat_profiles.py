"""Account-protected library of FLURUX game and network profiles."""

import json
import sqlite3
import unicodedata
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path

from route_manager.config import Settings
from route_manager.game_chat import EXTRA_PORT_FIELDS
from route_manager.profiles import protect

LEGACY_FIELDS = ("chat_text", "chat_voice", "chat_bypass", "chat_channels", "chat_tcp", "chat_udp")
CHAT_FIELDS = (*LEGACY_FIELDS, "chat_media", "chat_discord", *EXTRA_PORT_FIELDS)
GENERAL_NETWORK = "Любая сеть"


@dataclass(frozen=True)
class Profile:
    """A named library entry and the revision seen by the editor."""

    id: int
    revision: int
    game: str
    network: str


def _label(value: str) -> str:
    name = unicodedata.normalize("NFC", value.strip())
    if len(name) > 100 or not name.isprintable():
        raise ValueError("Введите название длиной до 100 символов без управляющих знаков.")
    return name


def _rules(data: object) -> dict[str, str]:
    if (
        not isinstance(data, dict)
        or set(data) not in (set(LEGACY_FIELDS), set(CHAT_FIELDS))
        or not all(isinstance(value, str) for value in data.values())
    ):
        raise ValueError("Запись игровых правил повреждена.")
    defaults = Settings()
    values = {key: data.get(key, getattr(defaults, key)) for key in CHAT_FIELDS}
    Settings(**values).chat_policy()
    return values


def _encrypt(data: object) -> bytes:
    return protect(json.dumps(data, ensure_ascii=False).encode("utf-8"))


class ChatLibrary:
    """Store encrypted names and rules independently of the current connection settings."""

    def __init__(self, directory: Path) -> None:
        self.path = directory / "game-chat.sqlite3"

    @contextmanager
    def _open(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        try:
            with closing(sqlite3.connect(self.path, timeout=1.0)) as db, db:
                if write:
                    db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS profiles ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, revision INTEGER NOT NULL, "
                    "names BLOB NOT NULL, rules BLOB NOT NULL)"
                )
                yield db
        except sqlite3.Error as exc:
            raise OSError(f"Не удалось открыть или записать библиотеку игр. {exc}") from exc

    @staticmethod
    def _entries(db: sqlite3.Connection) -> list[Profile]:
        items = []
        for key, revision, encrypted in db.execute("SELECT id, revision, names FROM profiles"):
            names = json.loads(protect(encrypted, decrypt=True))
            if (
                not isinstance(names, list)
                or len(names) != 2
                or not all(isinstance(n, str) for n in names)
            ):
                raise ValueError("Названия игры и сети в библиотеке повреждены.")
            items.append(Profile(key, revision, names[0], names[1]))
        return sorted(items, key=lambda p: (p.game.casefold(), p.network.casefold()))

    def entries(self) -> list[Profile]:
        """Return the saved games and networks without decrypting any rule lists."""
        if not self.path.exists():
            return []
        with self._open() as db:
            return self._entries(db)

    def create(self, game: str, network: str, rules: dict[str, str]) -> Profile:
        """Save a new game/network pair without replacing any existing entry."""
        if not game.strip():
            raise ValueError("Введите название игры.")
        game, network = _label(game), _label(network.strip() or GENERAL_NETWORK)
        names = _encrypt([game, network])
        payload = _encrypt(_rules(rules))
        with self._open(write=True) as db:
            if any(
                (p.game.casefold(), p.network.casefold()) == (game.casefold(), network.casefold())
                for p in self._entries(db)
            ):
                raise ValueError("Профиль с этой игрой и сетью уже существует.")
            cursor = db.execute(
                "INSERT INTO profiles(revision, names, rules) VALUES (1, ?, ?)", (names, payload)
            )
            assert cursor.lastrowid is not None
            return Profile(cursor.lastrowid, 1, game, network)

    def load(self, profile: Profile) -> dict[str, str]:
        """Read the exact revision selected in the library."""
        with self._open() as db:
            row = db.execute(
                "SELECT rules FROM profiles WHERE id=? AND revision=?",
                (profile.id, profile.revision),
            ).fetchone()
            if row is None:
                raise ValueError("Профиль изменён в другом окне. Выберите его ещё раз.")
            return _rules(json.loads(protect(row[0], decrypt=True)))

    def update(self, profile: Profile, rules: dict[str, str]) -> Profile:
        """Replace only the selected revision with the current game rules."""
        payload = _encrypt(_rules(rules))
        with self._open(write=True) as db:
            result = db.execute(
                "UPDATE profiles SET revision=revision+1, rules=? WHERE id=? AND revision=?",
                (payload, profile.id, profile.revision),
            )
            if result.rowcount != 1:
                raise ValueError("Профиль изменён в другом окне. Выберите его ещё раз.")

        return replace(profile, revision=profile.revision + 1)

    def remove(self, profile: Profile) -> None:
        """Remove only the library revision that the user confirmed."""
        with self._open(write=True) as db:
            result = db.execute(
                "DELETE FROM profiles WHERE id=? AND revision=?", (profile.id, profile.revision)
            )
            if result.rowcount != 1:
                raise ValueError("Профиль изменён в другом окне. Выберите его ещё раз.")
