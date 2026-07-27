import base64
import socket
from typing import Optional, Tuple

from .protocol import recv_json_frame, send_json_frame


def _duplex_send(host: str, port: int, channel: str, payload: bytes) -> Tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            send_json_frame(
                sock,
                {
                    "action": "send",
                    "channel": channel,
                    "payload_b64": base64.b64encode(payload).decode("ascii"),
                },
            )
            resp = recv_json_frame(sock)
    except OSError as e:
        return False, f"connection error ({e})"
    if resp.get("ok"):
        return True, "duplex"
    # If it's not duplex, the simple relay responds with "unknown action" for send
    if resp.get("error") == "unknown action":
        return False, "not duplex"
    return False, resp.get("error") or "send failed"


def _simple_send(host: str, port: int, channel: str, payload: bytes) -> Tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            send_json_frame(
                sock,
                {
                    "action": "send",
                    "channel": channel,
                    "payload_b64": base64.b64encode(payload).decode("ascii"),
                },
            )
            resp = recv_json_frame(sock)
    except OSError as e:
        return False, f"connection error ({e})"
    if resp.get("ok"):
        return True, "simple"
    return False, resp.get("error") or "send failed"


def send_ciphertext_bytes(host: str, port: int, channel: str, payload: bytes) -> str:
    """
    Send ciphertext to a channel, supporting either:
    - `net.duplex_server` (JSON actions: send/latest/sub/...)
    - `net.server` (JSON actions: send/recv)
    """
    ch = channel.strip()
    if not ch:
        raise ValueError("channel is required")

    ok, how = _duplex_send(host, port, ch, payload)
    if ok:
        return how

    # If we connected to simple relay, duplex "send" is unknown; fall back
    if how in ("not duplex",) or (isinstance(how, str) and how.startswith("connection error") is False):
        ok2, how2 = _simple_send(host, port, ch, payload)
        if ok2:
            return how2
        # Prefer the more specific error from simple send if duplex failed for other reasons
        raise RuntimeError(f"relay send failed (duplex: {how}; simple: {how2})")

    raise RuntimeError(f"relay send failed: {how}")


def _duplex_latest(host: str, port: int, channel: str) -> Tuple[Optional[bytes], str]:
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            send_json_frame(sock, {"action": "latest", "channel": channel})
            resp = recv_json_frame(sock)
    except OSError as e:
        return None, f"connection error ({e})"
    if resp.get("ok"):
        return base64.b64decode(resp["payload_b64"].encode("ascii")), "ok"
    if resp.get("error") == "unknown action":
        return None, "not duplex"
    return None, resp.get("error") or "latest failed"


def _simple_recv(host: str, port: int, channel: str) -> Tuple[Optional[bytes], str]:
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            send_json_frame(sock, {"action": "recv", "channel": channel})
            resp = recv_json_frame(sock)
    except OSError as e:
        return None, f"connection error ({e})"
    if resp.get("ok"):
        return base64.b64decode(resp["payload_b64"].encode("ascii")), "ok"
    return None, resp.get("error") or "recv failed"


def latest_ciphertext_bytes(host: str, port: int, channel: str) -> Optional[bytes]:
    ch = channel.strip()
    if not ch:
        raise ValueError("channel is required")

    data, st = _duplex_latest(host, port, ch)
    if st == "ok":
        return data
    if str(st).startswith("connection error"):
        raise RuntimeError(f"relay latest failed: {st}")
    if st in ("not duplex",):
        data2, st2 = _simple_recv(host, port, ch)
        if st2 == "ok":
            return data2
        if st2 in ("no message for channel", "recv failed"):
            return None
        if str(st2).startswith("connection error"):
            raise RuntimeError(f"relay recv failed: {st2}")
        return None
    if st in ("no message for channel", "latest failed"):
        return None
    # Unknown duplex state: try simple relay as a compatibility fallback
    data2, st2 = _simple_recv(host, port, ch)
    if st2 == "ok":
        return data2
    if st2 in ("no message for channel", "recv failed"):
        return None
    if str(st2).startswith("connection error"):
        raise RuntimeError(f"relay recv failed: duplex({st}) simple({st2})")
    return None
