# gui.py
import os
import sys

# Project root must be on path so `net.*` resolves when running this file directly
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from tkinter import (
    Label,
    Entry,
    Button,
    Text,
    END,
    Checkbutton,
    BooleanVar,
    Frame,
    PanedWindow,
    Scrollbar,
    Canvas,
)
from tkinter import filedialog
from key_manager import KeyManager
from RSA_algo import RSAAlgorithm
from net.relay_unified import latest_ciphertext_bytes, send_ciphertext_bytes
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from steganography_lsb import hide_bytes_in_image, extract_bytes_from_image
from paths import ASSETS_DIR, CHAT_DIR
from spam_detector import detect_spam, is_spam_message

class RSAGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("RSA Chat Messenger")
        # Fixed location under repo (see paths.py) — not cwd, so keys/inbox/outbox work from any launch folder
        self.base_directory = os.fspath(CHAT_DIR)

        # Local "channel" folders (organized inbox/outbox)
        self.inbox_dir = os.path.join(self.base_directory, "inbox")
        self.outbox_dir = os.path.join(self.base_directory, "outbox")
        self.stego_dir = os.path.join(self.base_directory, "stego")
        for d in (self.inbox_dir, self.outbox_dir, self.stego_dir):
            os.makedirs(d, exist_ok=True)
        # Make UI usable on small screens: auto-fit to display and allow scrolling.
        try:
            sw = self.root.winfo_screenwidth()
            sh = self.root.winfo_screenheight()
        except Exception:
            sw, sh = 980, 760
        w = max(520, min(980, sw - 60))
        h = max(560, min(820, sh - 120))
        self.root.minsize(520, 560)
        self.root.geometry(f"{w}x{h}")

        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)

        self.main_pane = PanedWindow(self.root, orient="vertical", sashrelief="raised", sashwidth=6)
        self.main_pane.grid(row=0, column=0, sticky="nsew")

        # Scrollable container for controls (key/encrypt/decrypt/transport/relay).
        self.controls_host = Frame(self.main_pane)
        self.controls_host.columnconfigure(0, weight=1)
        self.controls_host.rowconfigure(0, weight=1)

        self.controls_canvas = Canvas(self.controls_host, highlightthickness=0)
        self.controls_canvas.grid(row=0, column=0, sticky="nsew")
        self.controls_scroll = Scrollbar(self.controls_host, orient="vertical", command=self.controls_canvas.yview)
        self.controls_scroll.grid(row=0, column=1, sticky="ns")
        self.controls_canvas.configure(yscrollcommand=self.controls_scroll.set)

        self.top_container = Frame(self.controls_canvas, padx=10, pady=10)
        self.top_container.columnconfigure(0, weight=1)
        self._controls_window = self.controls_canvas.create_window((0, 0), window=self.top_container, anchor="nw")

        def _on_frame_configure(_evt=None):
            self.controls_canvas.configure(scrollregion=self.controls_canvas.bbox("all"))

        def _on_canvas_configure(evt):
            # Keep inner frame width in sync with available canvas width.
            self.controls_canvas.itemconfigure(self._controls_window, width=evt.width)

        self.top_container.bind("<Configure>", _on_frame_configure)
        self.controls_canvas.bind("<Configure>", _on_canvas_configure)

        def _on_mousewheel(evt):
            # Windows/Mac/Linux mousewheel compatibility.
            if getattr(evt, "delta", 0):
                self.controls_canvas.yview_scroll(int(-1 * (evt.delta / 120)), "units")
            else:
                # Linux (Button-4/5)
                if getattr(evt, "num", None) == 4:
                    self.controls_canvas.yview_scroll(-1, "units")
                elif getattr(evt, "num", None) == 5:
                    self.controls_canvas.yview_scroll(1, "units")

        self.controls_canvas.bind_all("<MouseWheel>", _on_mousewheel)
        self.controls_canvas.bind_all("<Button-4>", _on_mousewheel)
        self.controls_canvas.bind_all("<Button-5>", _on_mousewheel)

        # Create Frames for different sections
        self.key_gen_frame = Frame(self.top_container)
        self.key_gen_frame.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self.encrypt_frame = Frame(self.top_container)
        self.encrypt_frame.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        self.decrypt_frame = Frame(self.top_container)
        self.decrypt_frame.grid(row=2, column=0, sticky="ew", pady=(0, 10))

        # Initialize the key manager and RSA algorithm
        self.key_manager = KeyManager(self.base_directory)
        self.rsa_algo = RSAAlgorithm()

        # Transport mode (independent toggles; at least one should be enabled)
        self.transport_frame = Frame(self.top_container)
        self.transport_frame.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        self.transport_frame.columnconfigure(0, weight=1)
        Label(self.transport_frame, text="Transport", font=("Helvetica", 14)).grid(
            row=0, column=0, columnspan=3, pady=(5, 10), sticky="w"
        )
        self.use_file_transport = BooleanVar(value=True)
        self.use_network_transport = BooleanVar(value=True)
        Checkbutton(
            self.transport_frame,
            text="Use TXT file (save/read encrypted_message.txt)",
            variable=self.use_file_transport,
            command=self._toggle_relay_ui,
        ).grid(row=1, column=0, columnspan=3, sticky="w", padx=10)
        Checkbutton(
            self.transport_frame,
            text="Use Network (send/receive via relay server)",
            variable=self.use_network_transport,
            command=self._toggle_relay_ui,
        ).grid(row=2, column=0, columnspan=3, sticky="w", padx=10)

        # Relay settings (duplex server) - shared for send/recv
        self.relay_frame = Frame(self.top_container)
        self.relay_frame.grid(row=4, column=0, sticky="ew", pady=(0, 0))
        Label(self.relay_frame, text="Relay Server", font=("Helvetica", 14)).grid(
            row=0, column=0, columnspan=4, pady=(5, 10), sticky="w"
        )
        Label(self.relay_frame, text="Host / IP").grid(row=1, column=0, sticky="w", padx=10)
        self.relay_host_entry = Entry(self.relay_frame, width=30)
        self.relay_host_entry.grid(row=1, column=1, padx=10, sticky="ew")
        self.relay_host_entry.insert(0, "127.0.0.1")

        Label(self.relay_frame, text="Port").grid(row=1, column=2, sticky="w", padx=10)
        self.relay_port_entry = Entry(self.relay_frame, width=10)
        self.relay_port_entry.grid(row=1, column=3, padx=10, sticky="w")
        self.relay_port_entry.insert(0, "65432")
        self.relay_frame.columnconfigure(1, weight=1)
        self._toggle_relay_ui()

        # Key Generation Section
        self.key_gen_frame.columnconfigure(1, weight=1)
        Label(self.key_gen_frame, text="Generate Keys", font=("Helvetica", 14)).grid(row=0, column=0, columnspan=3, pady=(5, 10), sticky="w")
        Label(self.key_gen_frame, text="Your Name").grid(row=1, column=0, sticky="w", padx=10)
        self.key_name_entry = Entry(self.key_gen_frame, width=40)
        self.key_name_entry.grid(row=1, column=1, padx=10, sticky="ew")
        Button(self.key_gen_frame, text="Generate Keys", command=self.generate_keys).grid(row=1, column=2, padx=10, pady=5)

        # Encryption Section
        self.encrypt_frame.columnconfigure(1, weight=1)
        Label(self.encrypt_frame, text="Encrypt Message", font=("Helvetica", 14)).grid(row=0, column=0, columnspan=3, pady=(10, 10), sticky="w")
        Label(self.encrypt_frame, text="Your name").grid(row=1, column=0, sticky="w", padx=10, pady=10)
        self.sender_name_entry = Entry(self.encrypt_frame, width=40)
        self.sender_name_entry.grid(row=1, column=1, columnspan=2, padx=10, sticky="ew")

        Label(self.encrypt_frame, text="Recipient Name:").grid(row=2, column=0, sticky="w", padx=10)
        self.recipient_name_entry = Entry(self.encrypt_frame, width=40)
        self.recipient_name_entry.grid(row=2, column=1, columnspan=2, padx=10, sticky="ew")

        self.ensignature_enabled = BooleanVar()
        Checkbutton(self.encrypt_frame, text="Enable Signature", variable=self.ensignature_enabled,  command=self.toggle_signature_text_area2).grid(row=3, column=1, sticky="w", pady=(5, 10))
        Label(self.encrypt_frame, text="Message:").grid(row=4, column=0, sticky="w", padx=10)
        self.encrypt_entry = Entry(self.encrypt_frame, width=50)
        self.encrypt_entry.grid(row=4, column=1, padx=10, sticky="ew")
        Button(self.encrypt_frame, text="Encrypt", command=self.encrypt_message).grid(row=4, column=2, padx=10)

        # Steganography (encrypt side)
        self.encrypt_stego_enabled = BooleanVar(value=True)
        Checkbutton(
            self.encrypt_frame,
            text="Hide encrypted payload inside an image (steganography)",
            variable=self.encrypt_stego_enabled,
        ).grid(row=5, column=1, columnspan=2, sticky="w", padx=10, pady=(6, 2))
        Label(self.encrypt_frame, text="Cover image (PNG):").grid(row=6, column=0, sticky="w", padx=10)
        self.cover_image_entry = Entry(self.encrypt_frame, width=50)
        self.cover_image_entry.grid(row=6, column=1, padx=10, sticky="ew")
        self.cover_image_entry.insert(0, os.fspath(ASSETS_DIR / "cover.png"))
        Button(self.encrypt_frame, text="Browse", command=self._browse_cover_image).grid(row=6, column=2, padx=10)

        Label(self.encrypt_frame, text="Output stego image:").grid(row=7, column=0, sticky="w", padx=10)
        self.stego_output_entry = Entry(self.encrypt_frame, width=50)
        self.stego_output_entry.grid(row=7, column=1, padx=10, sticky="ew")
        self.stego_output_entry.insert(0, os.path.join(self.outbox_dir, "stego.png"))
        Button(self.encrypt_frame, text="Browse", command=self._browse_stego_output).grid(row=7, column=2, padx=10)

        # Decryption Section
        self.decrypt_frame.columnconfigure(1, weight=1)
        Label(self.decrypt_frame, text="Decrypt Message", font=("Helvetica", 14)).grid(row=0, column=0, columnspan=3, pady=(10, 10), sticky="w")
        self.designature_enabled = BooleanVar()
        Checkbutton(self.decrypt_frame, text="Message has signature", variable=self.designature_enabled, command=self.toggle_signature_text_area1).grid(row=1, column=0, sticky="w", pady=(5, 10))

        Label(self.decrypt_frame, text="Sender name").grid(row=2, column=0, sticky="w", padx=10, pady=10)
        self.sender_name_entry_sign = Entry(self.decrypt_frame, width=40)
        self.sender_name_entry_sign.grid(row=2, column=1, padx=10, sticky="ew")

        Label(self.decrypt_frame, text="Your name").grid(row=3, column=0, sticky="w", padx=10, pady=10)
        self.decryption_name_entry = Entry(self.decrypt_frame, width=40)
        self.decryption_name_entry.grid(row=3, column=1, padx=10, sticky="ew")

        Button(self.decrypt_frame, text="Decrypt", command=self.decrypt_message).grid(row=4, column=2, padx=10)

        # Steganography (decrypt side): default off so TXT ciphertext is used when
        # "encrypted_message.txt" exists; stego path would otherwise win and often
        # yields "Incorrect decryption" if an old/unrelated stego.png is in inbox.
        self.decrypt_stego_enabled = BooleanVar(value=False)
        Checkbutton(
            self.decrypt_frame,
            text="Extract encrypted payload from an image (steganography)",
            variable=self.decrypt_stego_enabled,
        ).grid(row=5, column=1, columnspan=2, sticky="w", padx=10, pady=(6, 2))

        Label(self.decrypt_frame, text="Stego image (PNG):").grid(row=6, column=0, sticky="w", padx=10)
        self.stego_input_entry = Entry(self.decrypt_frame, width=50)
        self.stego_input_entry.grid(row=6, column=1, padx=10, sticky="ew")
        self.stego_input_entry.insert(0, os.path.join(self.inbox_dir, "stego.png"))
        Button(self.decrypt_frame, text="Browse", command=self._browse_stego_input).grid(row=6, column=2, padx=10)

        # Output Box (resizable + scrollable)
        self.output_frame = Frame(self.main_pane, padx=10, pady=10)
        self.output_frame.columnconfigure(0, weight=1)
        self.output_frame.rowconfigure(1, weight=1)

        Label(self.output_frame, text="Output:").grid(row=0, column=0, sticky="nw", pady=(0, 6))

        self.output_text = Text(self.output_frame, height=12, wrap="word", undo=True)
        self.output_scroll = Scrollbar(self.output_frame, command=self.output_text.yview)
        self.output_text.configure(yscrollcommand=self.output_scroll.set)
        self.output_text.grid(row=1, column=0, sticky="nsew")
        self.output_scroll.grid(row=1, column=1, sticky="ns")

        # Spam Detection toggle
        self.spam_detection_enabled = BooleanVar(value=True)
        Checkbutton(
            self.output_frame,
            text="Enable Spam Detection",
            variable=self.spam_detection_enabled,
        ).grid(row=2, column=0, sticky="w", pady=(6, 2))

        self.main_pane.add(self.controls_host)
        self.main_pane.add(self.output_frame)
        # Give most vertical space to output by default
        self.root.update_idletasks()
        try:
            self.main_pane.sash_place(0, 0, int(self.root.winfo_height() * 0.62))
        except Exception:
            pass

        self.toggle_signature_text_area1()
        self.toggle_signature_text_area2()

    def _browse_cover_image(self):
        path = filedialog.askopenfilename(
            title="Select cover image",
            filetypes=[("PNG Images", "*.png"), ("All files", "*.*")],
            initialdir=self.stego_dir,
        )
        if path:
            self.cover_image_entry.delete(0, END)
            self.cover_image_entry.insert(0, path)

    def _browse_stego_output(self):
        path = filedialog.asksaveasfilename(
            title="Save stego image as",
            defaultextension=".png",
            filetypes=[("PNG Images", "*.png"), ("All files", "*.*")],
            initialdir=self.outbox_dir,
        )
        if path:
            self.stego_output_entry.delete(0, END)
            self.stego_output_entry.insert(0, path)

    def _browse_stego_input(self):
        path = filedialog.askopenfilename(
            title="Select stego image",
            filetypes=[("PNG Images", "*.png"), ("All files", "*.*")],
            initialdir=self.inbox_dir,
        )
        if path:
            self.stego_input_entry.delete(0, END)
            self.stego_input_entry.insert(0, path)

    @staticmethod
    def _norm_path(s: str) -> str:
        s = (s or "").strip()
        if not s:
            return s
        return os.path.normpath(os.path.expanduser(s))

    def _ciphertext_txt_candidates(self):
        """
        Collect inbox and outbox encrypted_message.txt (deduped by realpath).

        Order by modification time newest-first. Previously inbox was always tried
        first; a stale inbox file still decrypted successfully and hid a fresh
        outbox encrypt, so changing the message in the UI appeared to have no effect.
        """
        paths = [
            os.path.join(self.inbox_dir, "encrypted_message.txt"),
            os.path.join(self.outbox_dir, "encrypted_message.txt"),
        ]
        out, seen = [], set()
        for p in paths:
            if not os.path.isfile(p) or os.path.getsize(p) == 0:
                continue
            r = os.path.realpath(p)
            if r in seen:
                continue
            seen.add(r)
            out.append(p)
        out.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        return out

    def _decrypt_from_ciphertext_txt_files(self, user_name: str, sender_name: str, verify_signature: bool):
        """Try each encrypted_message.txt candidate until RSA-OAEP succeeds."""
        candidates = self._ciphertext_txt_candidates()
        if not candidates:
            raise FileNotFoundError("encrypted_message.txt not found in inbox or outbox (or files are empty).")
        last_err = None
        for read_path in candidates:
            try:
                msg, ok = self.rsa_algo.decrypt_message(
                    user_name, read_path, sender_name, verify_signature
                )
                if len(candidates) > 1:
                    self.output_text.insert(END, f"Decrypted using: {read_path}\n")
                return msg, ok, read_path
            except Exception as e:
                last_err = e
                continue
        raise last_err

    def _resolve_stego_input_path(self, raw: str):
        """
        If the path in the field exists, use it. Otherwise try inbox/<basename> then outbox/<basename>
        (encrypt writes to outbox; after relay, same name often lands in inbox).
        """
        raw = (raw or "").strip()
        p = self._norm_path(raw) if raw else ""
        if p and os.path.isfile(p):
            return p, False
        base = os.path.basename(p) if p else "stego.png"
        if not base:
            base = "stego.png"
        for folder in (self.inbox_dir, self.outbox_dir):
            cand = os.path.join(folder, base)
            if os.path.isfile(cand):
                use_note = (not p) or (os.path.normpath(p) != os.path.normpath(cand))
                return cand, use_note
        return None, False

    def _toggle_relay_ui(self):
        enabled = "normal" if self.use_network_transport.get() else "disabled"
        self.relay_host_entry.config(state=enabled)
        self.relay_port_entry.config(state=enabled)

    def _transport_selection(self):
        use_file = self.use_file_transport.get()
        use_net = self.use_network_transport.get()
        if not use_file and not use_net:
            raise ValueError("Select at least one transport mode (TXT file and/or Network).")
        return use_file, use_net

    def _relay_hostport(self):
        host = self.relay_host_entry.get().strip()
        port_s = self.relay_port_entry.get().strip()
        if not host:
            raise ValueError("Relay host is required")
        try:
            port = int(port_s)
        except ValueError:
            raise ValueError("Relay port must be a number")
        return host, port

    def _load_user_key_bytes(self, username: str, key_type: str) -> RSA.RsaKey:
        key_path = os.path.join(self.base_directory, username, f"{username}_{key_type}.pem")
        if not os.path.exists(key_path):
            raise FileNotFoundError(f"{key_type.capitalize()} key for '{username}' not found at {key_path}")
        with open(key_path, "rb") as f:
            return RSA.import_key(f.read())

    def _decrypt_payload_bytes(self, user_name: str, sender_name: str, payload: bytes, verify_signature: bool):
        if len(payload) < 4:
            raise ValueError("Invalid ciphertext payload (too small).")

        sig_len = int.from_bytes(payload[:4], "big")
        signature = payload[4 : 4 + sig_len] if sig_len > 0 else b""
        encrypted_message = payload[4 + sig_len :]

        private_key = self._load_user_key_bytes(user_name, "private")
        cipher = PKCS1_OAEP.new(private_key)
        decrypted_message = cipher.decrypt(encrypted_message).decode()

        if verify_signature:
            if not sender_name:
                raise ValueError("Sender name is required when signature verification is enabled.")
            hash_obj = SHA256.new(decrypted_message.encode())
            public_key = self._load_user_key_bytes(sender_name, "public")
            try:
                pkcs1_15.new(public_key).verify(hash_obj, signature)
                return decrypted_message, True
            except (ValueError, TypeError):
                return decrypted_message, False

        return decrypted_message, False

    def toggle_signature_text_area1(self):
        if self.designature_enabled.get():
            self.sender_name_entry_sign.config(state="normal")
        else:
            self.sender_name_entry_sign.config(state="disabled")

    def toggle_signature_text_area2(self):
        # Sender name should always be editable; signature option only affects signing behavior.
        self.sender_name_entry.config(state="normal")

    def generate_keys(self):
        """Generate RSA public and private keys and save them to a user's directory."""
        key_name = self.key_name_entry.get().strip().lower()
        if not key_name:
            self.output_text.insert(END, "Key generation failed: Name is required.\n")
            return

        user_directory = os.path.join(self.base_directory, key_name)
        os.makedirs(user_directory, exist_ok=True)

        try:
            self.key_manager.generate_keys(key_name, user_directory)
            self.output_text.insert(END, f"Keys generated and saved in {user_directory}\n")
        except Exception as e:
            self.output_text.insert(END, f"Error generating keys: {str(e)}\n")

    def encrypt_message(self):
        """Encrypt the message using the recipient's public key and sign it if requested."""
        sender_name = self.sender_name_entry.get().strip().lower()
        recipient_name = self.recipient_name_entry.get().strip().lower()
        message = self.encrypt_entry.get().strip()

        if not sender_name or not recipient_name or not message:
            self.output_text.insert(END, "Encryption cancelled: All fields are required.\n")
            return

        try:
            use_file, use_net = self._transport_selection()

            # Encrypt the message
            full_message = f"From: {sender_name}\nTo: {recipient_name}\nMessage: {message}"
            encrypted_message, signature = self.rsa_algo.encrypt_message(full_message, sender_name, recipient_name, self.ensignature_enabled.get())

            save_path = os.path.join(self.outbox_dir, "encrypted_message.txt")
            payload = len(signature).to_bytes(4, "big") + signature + encrypted_message
            stego_path = self._norm_path(self.stego_output_entry.get())

            if self.encrypt_stego_enabled.get():
                cover = self._norm_path(self.cover_image_entry.get())
                if not cover:
                    raise ValueError("Cover image path is required for steganography.")
                if not stego_path:
                    raise ValueError("Output stego image path is required for steganography.")
                if not os.path.isfile(cover):
                    raise FileNotFoundError(f"Cover image not found: {cover}")
                hide_bytes_in_image(cover, payload, stego_path)
                self.output_text.insert(END, f"Stego image created: {stego_path}\n")

                if use_file:
                    # Also save raw payload for debugging/compatibility
                    with open(save_path, "wb") as enc_file:
                        enc_file.write(payload)
                    self.output_text.insert(END, f"(Also) Encrypted payload saved to {save_path}\n")
            else:
                if use_file:
                    with open(save_path, "wb") as enc_file:
                        enc_file.write(payload)
                    self.output_text.insert(END, f"Encrypted message saved to {save_path}\n")

            if use_net:
                host, port = self._relay_hostport()
                to_send = payload
                if self.encrypt_stego_enabled.get():
                    # Send the stego image bytes instead of raw ciphertext
                    if not stego_path or not os.path.exists(stego_path):
                        raise FileNotFoundError("Stego image not found to send. Create it first.")
                    with open(stego_path, "rb") as f:
                        to_send = f.read()
                mode = send_ciphertext_bytes(host, port, recipient_name, to_send)
                sent_kind = "stego image" if self.encrypt_stego_enabled.get() else "ciphertext"
                self.output_text.insert(
                    END,
                    f"Sent {sent_kind} via {mode} to channel '{recipient_name}' on {host}:{port}\n",
                )

        except Exception as e:
            self.output_text.insert(END, f"Encryption failed: {str(e)}\n")

    def decrypt_message(self):
        """Decrypt the message using the user's private key and verify the signature if available."""
        user_name = self.decryption_name_entry.get().strip().lower()
        sender_name = self.sender_name_entry_sign.get().strip().lower()

        if not user_name:
            self.output_text.insert(END, "Decryption cancelled: User name is required.\n")
            return

        inbox_ciphertext = os.path.join(self.inbox_dir, "encrypted_message.txt")

        try:
            use_file, use_net = self._transport_selection()

            if use_net:
                host, port = self._relay_hostport()
                received = latest_ciphertext_bytes(host, port, user_name)
                if received is None:
                    self.output_text.insert(END, f"No ciphertext waiting on channel '{user_name}'\n")
                    return

                payload = received
                if self.decrypt_stego_enabled.get():
                    # Interpret received bytes as a PNG stego image
                    recv_stego_path = os.path.join(self.inbox_dir, f"received_{user_name}.png")
                    with open(recv_stego_path, "wb") as f:
                        f.write(received)
                    self.output_text.insert(END, f"Saved received stego image to {recv_stego_path}\n")
                    payload = extract_bytes_from_image(recv_stego_path)

                if use_file and (not self.decrypt_stego_enabled.get()):
                    with open(inbox_ciphertext, "wb") as f:
                        f.write(payload)
                    self.output_text.insert(END, f"Downloaded latest ciphertext for '{user_name}' into {inbox_ciphertext}\n")
                    decrypted_message, signature_valid = self.rsa_algo.decrypt_message(
                        user_name, inbox_ciphertext, sender_name, self.designature_enabled.get()
                    )
                elif use_file and self.decrypt_stego_enabled.get():
                    decrypted_message, signature_valid = self._decrypt_payload_bytes(
                        user_name, sender_name, payload, self.designature_enabled.get()
                    )
                    with open(inbox_ciphertext, "wb") as f:
                        f.write(payload)
                    self.output_text.insert(END, f"Extracted ciphertext into {inbox_ciphertext}\n")
                else:
                    decrypted_message, signature_valid = self._decrypt_payload_bytes(
                        user_name, sender_name, payload, self.designature_enabled.get()
                    )
            else:
                if self.decrypt_stego_enabled.get():
                    stego_path, stego_auto = self._resolve_stego_input_path(
                        self.stego_input_entry.get()
                    )
                    if not stego_path:
                        self.output_text.insert(END, "Decryption cancelled: stego image not found.\n")
                        return
                    if stego_auto:
                        self.output_text.insert(END, f"Using stego image: {stego_path}\n")
                    payload = extract_bytes_from_image(stego_path)
                    txt_fallback_path = None
                    try:
                        decrypted_message, signature_valid = self._decrypt_payload_bytes(
                            user_name, sender_name, payload, self.designature_enabled.get()
                        )
                    except Exception as stego_err:
                        cands = self._ciphertext_txt_candidates()
                        if cands:
                            self.output_text.insert(
                                END,
                                f"Stego decrypt failed ({stego_err}); trying encrypted_message.txt ({len(cands)} candidate(s)).\n",
                            )
                            decrypted_message, signature_valid, txt_fallback_path = (
                                self._decrypt_from_ciphertext_txt_files(
                                    user_name, sender_name, self.designature_enabled.get()
                                )
                            )
                        else:
                            raise
                    if use_file:
                        to_save = payload
                        if txt_fallback_path is not None:
                            with open(txt_fallback_path, "rb") as src:
                                to_save = src.read()
                        with open(inbox_ciphertext, "wb") as f:
                            f.write(to_save)
                        self.output_text.insert(END, f"Saved ciphertext to {inbox_ciphertext}\n")
                else:
                    if not self._ciphertext_txt_candidates():
                        self.output_text.insert(
                            END,
                            "Decryption cancelled: encrypted_message.txt not found in inbox or outbox.\n",
                        )
                        return
                    decrypted_message, signature_valid, _used_path = self._decrypt_from_ciphertext_txt_files(
                        user_name, sender_name, self.designature_enabled.get()
                    )
            self.output_text.insert(END, f"Decrypted Message: {decrypted_message}\n")

            # Spam Detection
            if self.spam_detection_enabled.get():
                spam_result = detect_spam(decrypted_message)
                self.output_text.insert(END, f"{spam_result['message']}\n")
                if spam_result['is_spam']:
                    self.output_text.tag_config("spam_warning", foreground="red", font=("Helvetica", 10, "bold"))
                    self.output_text.insert(END, "\n⚠️ CAUTION: This message was flagged as potential spam!\n", "spam_warning")

            if self.designature_enabled.get():
                if signature_valid:
                    self.output_text.insert(END, "Signature verification successful. Message is authentic.\n")
                else:
                    self.output_text.insert(END, "Signature verification failed. Message may have been tampered with.\n")

        except FileNotFoundError as e:
            self.output_text.insert(END, f"Decryption failed: {str(e)}\n")
        except Exception as e:
            self.output_text.insert(END, f"Decryption failed: {str(e)}\n")
