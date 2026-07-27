import argparse
import base64
import socket
import threading
from typing import Dict, Optional

from .protocol import recv_json_frame, send_json_frame


class RelayStore:
    """
    In-memory mailbox keyed by channel string.
    Stores only the latest payload per channel.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._messages: Dict[str, bytes] = {}

    def put(self, channel: str, payload: bytes) -> None:
        with self._lock:
            self._messages[channel] = payload

    def get(self, channel: str) -> Optional[bytes]:
        with self._lock:
            return self._messages.get(channel)


def handle_client(conn: socket.socket, addr, store: RelayStore) -> None:
    try:
        req = recv_json_frame(conn)
        action = req.get("action")
        channel = req.get("channel")
        if not isinstance(channel, str) or not channel:
            send_json_frame(conn, {"ok": False, "error": "channel is required"})
            return

        if action == "send":
            b64 = req.get("payload_b64")
            if not isinstance(b64, str) or not b64:
                send_json_frame(conn, {"ok": False, "error": "payload_b64 is required"})
                return
            try:
                payload = base64.b64decode(b64.encode("ascii"), validate=True)
            except Exception:
                send_json_frame(conn, {"ok": False, "error": "payload_b64 is invalid base64"})
                return

            store.put(channel, payload)
            send_json_frame(conn, {"ok": True, "stored_bytes": len(payload)})
            return

        if action == "recv":
            payload = store.get(channel)
            if payload is None:
                send_json_frame(conn, {"ok": False, "error": "no message for channel"})
                return
            send_json_frame(
                conn,
                {"ok": True, "payload_b64": base64.b64encode(payload).decode("ascii"), "bytes": len(payload)},
            )
            return

        send_json_frame(conn, {"ok": False, "error": "unknown action"})
    except Exception as e:
        try:
            send_json_frame(conn, {"ok": False, "error": str(e)})
        except Exception:
            pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main() -> None:
    ap = argparse.ArgumentParser(description="Ciphertext relay server (TCP).")
    ap.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0).")
    ap.add_argument("--port", type=int, default=65432, help="Bind port (default: 65432).")
    args = ap.parse_args()

    store = RelayStore()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(100)
    print(f"Relay server listening on {args.host}:{args.port}")

    while True:
        conn, addr = server.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr, store), daemon=True)
        t.start()


if __name__ == "__main__":
    main()

