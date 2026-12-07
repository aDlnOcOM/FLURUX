"""Built-in DNS presets and validated sing-box resolver configurations."""

import ipaddress
import re
from dataclasses import dataclass

PROTOCOLS = {
    "local": "Системный DNS Windows",
    "udp": "Обычный DNS · UDP",
    "tcp": "Обычный DNS · TCP",
    "https": "DNS over HTTPS",
    "tls": "DNS over TLS",
}
PORTS = {"local": 0, "udp": 53, "tcp": 53, "https": 443, "tls": 853}


@dataclass(frozen=True)
class Resolver:
    """One concrete choice of upstream; no external lookup is necessary to read it."""

    name: str = "DNS Windows"
    protocol: str = "local"
    address: str = ""
    port: int = 0
    tls_name: str = ""
    path: str = ""
    interface: str = ""
    vpn: bool = False

    @classmethod
    def read(cls, data: object, *, tunneled: bool = False) -> "Resolver":
        """Decode and validate a saved snapshot, including old profiles with defaults."""
        if not isinstance(data, dict):
            raise ValueError("Повреждена запись DNS.")
        try:
            item = cls(**data)
        except TypeError as err:
            raise ValueError("Неизвестное поле DNS.") from err
        item.server(tunneled=tunneled)
        return item

    def server(self, *, tunneled: bool = False) -> dict[str, object]:
        """Build a server that uses the selected protocol and TLS identity."""
        if not all(
            isinstance(s, str) and (not s or s.isprintable())
            for s in (
                self.name,
                self.protocol,
                self.address,
                self.tls_name,
                self.path,
                self.interface,
            )
        ):
            raise ValueError("Проверьте поля DNS.")
        if (
            not self.name.strip()
            or len(self.name) > 100
            or self.protocol not in PROTOCOLS
            or type(self.vpn) is not bool
        ):
            raise ValueError("Укажите название и протокол DNS.")
        result: dict[str, object] = {"type": self.protocol, "tag": "secure"}
        if self.protocol == "local":
            if tunneled:
                raise ValueError("Для DNS внутри туннеля выберите сервер с IP-адресом.")
            if (
                self.vpn
                or self.address
                or self.port
                or self.interface
                or self.tls_name
                or self.path
            ):
                raise ValueError("Системный DNS использует настройки Windows.")
            return result
        try:
            address = ipaddress.ip_address(self.address)
        except ValueError:
            raise ValueError("Укажите IPv4 или IPv6 DNS-сервера.") from None
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Порт DNS должен быть от 1 до 65535.")
        if self.vpn and not tunneled and not self.interface.strip():
            raise ValueError("Укажите имя VPN-интерфейса Windows для AmneziaDNS.")
        result.update(server=str(address), server_port=self.port)
        if self.interface and not tunneled:
            result["bind_interface"] = self.interface
        if self.protocol in ("tls", "https"):
            if len(self.tls_name) > 253 or not all(
                re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                for label in self.tls_name.split(".")
            ):
                raise ValueError("Укажите DNS-имя из TLS-сертификата.")
            result["tls"] = {"enabled": True, "server_name": self.tls_name}
        if self.protocol == "https":
            if not re.fullmatch(r"/[A-Za-z0-9._~/%+!$&'()*,:=@-]{0,511}", self.path):
                raise ValueError("Укажите путь DoH, например /dns-query.")
            result["path"] = self.path
        return result


def presets() -> list[Resolver]:
    """Return offline system, public and self-hosted resolver choices."""
    result = [Resolver()]
    for name, address, tls_name in (
        ("Cloudflare", "1.1.1.1", "cloudflare-dns.com"),
        ("Google Public DNS", "8.8.8.8", "dns.google"),
        ("Quad9", "9.9.9.9", "dns.quad9.net"),
    ):
        for proto in ("https", "tls", "udp", "tcp"):
            identity = "one.one.one.one" if name == "Cloudflare" and proto == "tls" else tls_name
            result.append(
                Resolver(
                    name,
                    proto,
                    address,
                    PORTS[proto],
                    identity if proto in ("https", "tls") else "",
                    "/dns-query" if proto == "https" else "",
                )
            )
    result.append(Resolver("AmneziaDNS · свой VPN", "udp", "", 53, vpn=True))
    return result
