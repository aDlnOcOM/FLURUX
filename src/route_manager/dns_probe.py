"""Small DNS checks shared by diagnostics and the opt-in Windows DNS session."""

import secrets
import socket
from time import monotonic


def _receive(sock: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        sock.settimeout(max(0.001, deadline - monotonic()))
        if monotonic() >= deadline or not (chunk := sock.recv(size - len(data))):
            raise OSError("Неполный ответ DNS по TCP.")
        data.extend(chunk)
    return bytes(data)


def dns_sample(local: int, hostname: str, *, tcp: bool = False) -> float:
    """Measure a loopback DNS query with a matching question and a successful answer."""
    tx = secrets.token_bytes(2)
    question = (
        b"".join(
            bytes([len(part)]) + part for part in hostname.rstrip(".").encode("idna").split(b".")
        )
        + b"\0\0\1\0\1"
    )
    message = tx + b"\1\0\0\1\0\0\0\0\0\0" + question
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        start = monotonic()
        sock.settimeout(4)
        sock.connect(("127.0.0.1", local))
        if tcp:
            sock.sendall(len(message).to_bytes(2, "big") + message)
            size = int.from_bytes(_receive(sock, 2, start + 4), "big")
            reply = _receive(sock, size, start + 4)
        else:
            sock.send(message)
            reply = sock.recv(4096)
    if (
        len(reply) <= 12 + len(question)
        or reply[:2] != tx
        or reply[2] & 0xFA != 128
        or reply[3] & 15
        or reply[4:6] != b"\0\1"
        or reply[6:8] == b"\0\0"
        or reply[12 : 12 + len(question)].lower() != question.lower()
    ):
        raise OSError("DNS-ответ не содержит успешного результата.")
    return (monotonic() - start) * 1000
