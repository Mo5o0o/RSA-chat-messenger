import argparse
import base64
import socket
from pathlib import Path

from .protocol import recv_json_frame, send_json_frame


def cmd_send(args: argparse.Namespace) -> int:
    data = Path(args.file).read_bytes()
    req = {
        "action": "send",
        "channel": args.channel,
        "payload_b64": base64.b64encode(data).decode("ascii"),
    }
    with socket.create_connection((args.host, args.port), timeout=10) as sock:
        send_json_frame(sock, req)
        resp = recv_json_frame(sock)
    if not resp.get("ok"):
        raise SystemExit(f"Send failed: {resp.get('error')}")
    print(f"Sent {resp.get('stored_bytes')} bytes to channel '{args.channel}'")
    return 0


def cmd_recv(args: argparse.Namespace) -> int:
    req = {"action": "recv", "channel": args.channel}
    with socket.create_connection((args.host, args.port), timeout=10) as sock:
        send_json_frame(sock, req)
        resp = recv_json_frame(sock)
    if not resp.get("ok"):
        raise SystemExit(f"Recv failed: {resp.get('error')}")
    payload = base64.b64decode(resp["payload_b64"].encode("ascii"))
    Path(args.out).write_bytes(payload)
    print(f"Received {resp.get('bytes')} bytes into '{args.out}'")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="Ciphertext relay client.")
    ap.add_argument("--host", required=True, help="Relay server host/IP.")
    ap.add_argument("--port", type=int, default=65432, help="Relay server port (default: 65432).")

    sub = ap.add_subparsers(dest="cmd", required=True)

    ap_send = sub.add_parser("send", help="Send a ciphertext file to a channel.")
    ap_send.add_argument("--channel", required=True, help="Mailbox/channel name (e.g. bob).")
    ap_send.add_argument("--file", required=True, help="Path to ciphertext file to send.")
    ap_send.set_defaults(func=cmd_send)

    ap_recv = sub.add_parser("recv", help="Receive the latest ciphertext file from a channel.")
    ap_recv.add_argument("--channel", required=True, help="Mailbox/channel name (e.g. bob).")
    ap_recv.add_argument("--out", default="encrypted_message.txt", help="Where to save received bytes.")
    ap_recv.set_defaults(func=cmd_recv)

    args = ap.parse_args()
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()

