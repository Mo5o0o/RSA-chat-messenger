import json
import socket
import struct
from typing import Any, Dict, Tuple


MAX_FRAME_BYTES = 50 * 1024 * 1024  # 50MB safety limit


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise ConnectionError("Socket closed while receiving data")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def send_json_frame(sock: socket.socket, obj: Dict[str, Any]) -> None:
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    header = struct.pack("!I", len(payload))
    sock.sendall(header + payload)


def recv_json_frame(sock: socket.socket) -> Dict[str, Any]:
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    if length <= 0 or length > MAX_FRAME_BYTES:
        raise ValueError(f"Invalid frame length: {length}")
    payload = _recv_exact(sock, length)
    return json.loads(payload.decode("utf-8"))


def split_hostport(value: str) -> Tuple[str, int]:
    if ":" not in value:
        raise ValueError("Expected HOST:PORT")
    host, port_s = value.rsplit(":", 1)
    return host, int(port_s)

