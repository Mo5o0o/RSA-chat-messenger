import argparse
import base64
import os
import socket
import threading
import time
from pathlib import Path

from .protocol import recv_json_frame, send_json_frame


def _safe_mkdir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)


def _timestamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def recv_loop(sock: socket.socket, outdir: Path, channel: str) -> None:
    _safe_mkdir(outdir)
    while True:
        msg = recv_json_frame(sock)
        if msg.get("type") == "msg" and msg.get("channel") == channel:
            payload = base64.b64decode(msg["payload_b64"].encode("ascii"))
            out_path = outdir / f"{channel}-{_timestamp()}.bin"
            out_path.write_bytes(payload)
            print(f"\n[RECV] {msg.get('bytes')} bytes saved to {out_path}\n> ", end="", flush=True)
        else:
            # ack/hello/errors; keep it visible but compact
            if msg.get("type") == "hello":
                continue
            if msg.get("ok") is False:
                print(f"\n[SERVER-ERR] {msg.get('error')}\n> ", end="", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="Full-duplex ciphertext relay client.")
    ap.add_argument("--host", required=True, help="Relay server host/IP.")
    ap.add_argument("--port", type=int, default=65432, help="Relay server port (default: 65432).")
    ap.add_argument("--channel", required=True, help="Channel/mailbox name (e.g. bob).")
    ap.add_argument(
        "--outdir",
        default="inbox",
        help="Directory to save received ciphertext files (default: inbox).",
    )
    args = ap.parse_args()

    outdir = Path(args.outdir)

    sock = socket.create_connection((args.host, args.port), timeout=10)
    try:
        send_json_frame(sock, {"action": "sub", "channel": args.channel})
        while True:
            msg = recv_json_frame(sock)
            if msg.get("type") == "hello":
                continue
            if msg.get("ok") is True and msg.get("subscribed") == args.channel:
                break
            raise SystemExit(f"Subscribe failed: {msg}")

        t = threading.Thread(target=recv_loop, args=(sock, outdir, args.channel), daemon=True)
        t.start()

        print("Connected. Commands:")
        print("  /send <path-to-cipher-file>   (sends bytes to this channel)")
        print("  /latest                       (pull latest once)")
        print("  /quit")
        while True:
            line = input("> ").strip()
            if not line:
                continue
            if line == "/quit":
                return
            if line == "/latest":
                send_json_frame(sock, {"action": "latest"})
                resp = recv_json_frame(sock)
                if not resp.get("ok"):
                    print(f"[LATEST] {resp.get('error')}")
                    continue
                payload = base64.b64decode(resp["payload_b64"].encode("ascii"))
                out_path = outdir / f"{args.channel}-{_timestamp()}-latest.bin"
                out_path.write_bytes(payload)
                print(f"[LATEST] {resp.get('bytes')} bytes saved to {out_path}")
                continue
            if line.startswith("/send "):
                path = line[len("/send ") :].strip().strip('"')
                data = Path(path).read_bytes()
                send_json_frame(
                    sock,
                    {
                        "action": "send",
                        "channel": args.channel,
                        "payload_b64": base64.b64encode(data).decode("ascii"),
                    },
                )
                resp = recv_json_frame(sock)
                if not resp.get("ok"):
                    print(f"[SEND] failed: {resp.get('error')}")
                else:
                    print(f"[SEND] sent {resp.get('stored_bytes')} bytes (delivered to {resp.get('delivered')})")
                continue

            print("Unknown command. Use /send, /latest, /quit.")
    finally:
        try:
            sock.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()

