import argparse
import base64
import socket
import threading
from dataclasses import dataclass, field
from typing import Dict, Optional, Set

from .protocol import recv_json_frame, send_json_frame


@dataclass(eq=False)
class ClientConn:
    sock: socket.socket
    lock: threading.Lock = field(default_factory=threading.Lock)
    channel: Optional[str] = None

    def send(self, obj) -> None:
        with self.lock:
            send_json_frame(self.sock, obj)


class Hub:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subs: Dict[str, Set[ClientConn]] = {}
        self._latest: Dict[str, bytes] = {}

    def subscribe(self, channel: str, client: ClientConn) -> None:
        with self._lock:
            self._subs.setdefault(channel, set()).add(client)
            client.channel = channel

    def unsubscribe(self, client: ClientConn) -> None:
        with self._lock:
            ch = client.channel
            if not ch:
                return
            subs = self._subs.get(ch)
            if subs:
                subs.discard(client)
                if not subs:
                    self._subs.pop(ch, None)
            client.channel = None

    def put_and_broadcast(self, channel: str, payload: bytes) -> int:
        with self._lock:
            self._latest[channel] = payload
            subs = list(self._subs.get(channel, set()))
        msg = {
            "type": "msg",
            "channel": channel,
            "payload_b64": base64.b64encode(payload).decode("ascii"),
            "bytes": len(payload),
        }
        delivered = 0
        for c in subs:
            try:
                c.send(msg)
                delivered += 1
            except Exception:
                # receiver will be cleaned up on its own thread when it errors
                pass
        return delivered

    def latest(self, channel: str) -> Optional[bytes]:
        with self._lock:
            return self._latest.get(channel)


def handle_client(conn: socket.socket, addr, hub: Hub) -> None:
    client = ClientConn(conn)
    try:
        while True:
            req = recv_json_frame(conn)
            action = req.get("action")

            if action == "sub":
                channel = req.get("channel")
                if not isinstance(channel, str) or not channel:
                    client.send({"ok": False, "error": "channel is required"})
                    continue
                hub.subscribe(channel, client)
                client.send({"ok": True, "subscribed": channel})
                continue

            if action == "unsub":
                hub.unsubscribe(client)
                client.send({"ok": True})
                continue

            if action == "send":
                channel = req.get("channel") or client.channel
                if not isinstance(channel, str) or not channel:
                    client.send({"ok": False, "error": "channel is required (or subscribe first)"})
                    continue

                b64 = req.get("payload_b64")
                if not isinstance(b64, str) or not b64:
                    client.send({"ok": False, "error": "payload_b64 is required"})
                    continue

                try:
                    payload = base64.b64decode(b64.encode("ascii"), validate=True)
                except Exception:
                    client.send({"ok": False, "error": "payload_b64 is invalid base64"})
                    continue

                delivered = hub.put_and_broadcast(channel, payload)
                client.send({"ok": True, "stored_bytes": len(payload), "delivered": delivered, "channel": channel})
                continue

            if action == "latest":
                channel = req.get("channel") or client.channel
                if not isinstance(channel, str) or not channel:
                    client.send({"ok": False, "error": "channel is required (or subscribe first)"})
                    continue
                payload = hub.latest(channel)
                if payload is None:
                    client.send({"ok": False, "error": "no message for channel"})
                    continue
                client.send(
                    {
                        "ok": True,
                        "channel": channel,
                        "payload_b64": base64.b64encode(payload).decode("ascii"),
                        "bytes": len(payload),
                    }
                )
                continue

            client.send({"ok": False, "error": "unknown action"})
    except Exception:
        pass
    finally:
        hub.unsubscribe(client)
        try:
            conn.close()
        except Exception:
            pass


def main() -> None:
    ap = argparse.ArgumentParser(description="Full-duplex ciphertext relay server (TCP).")
    ap.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0).")
    ap.add_argument("--port", type=int, default=65432, help="Bind port (default: 65432).")
    args = ap.parse_args()

    hub = Hub()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(200)
    print(f"Duplex relay listening on {args.host}:{args.port}")

    while True:
        conn, addr = server.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr, hub), daemon=True)
        t.start()


if __name__ == "__main__":
    main()

