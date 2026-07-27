# RSA Chat Messenger

> **University course project** — built for a **Cryptography and Network Security** course. The app demonstrates RSA encryption, digital signatures, steganography, and secure message transport over a TCP relay.

A desktop secure messaging application built with Python. Messages are encrypted with RSA-OAEP, optionally signed, and can be hidden inside PNG images using LSB steganography. A TCP relay lets two users exchange ciphertext over a network. An optional ML spam detector flags suspicious content after decryption.

## About this project

This repository was developed as a **Cryptography and Network Security university course project**. It applies core course topics in a practical secure-messaging demo:

- **Cryptography:** RSA key generation, PKCS#1 OAEP encryption/decryption, SHA-256 digital signatures
- **Steganography:** hiding ciphertext in PNG images using LSB encoding
- **Network security:** TCP relay for ciphertext transport (simple and full-duplex modes), end-to-end encryption on the client
- **Key management:** per-user PEM key pairs stored locally under `data/`

An optional **spam detection** module (`ml/`) was added as a bonus feature to classify decrypted messages; it is not the main focus of the course project.

## Features

- **RSA encryption** — 2048-bit keys, PKCS#1 OAEP for message encryption
- **Digital signatures** — optional SHA-256 signing to verify sender authenticity
- **Steganography** — hide ciphertext inside PNG images (LSB encoding)
- **Network relay** — simple or full-duplex TCP transport for ciphertext files
- **Spam detection** *(optional)* — scikit-learn classifier warns about likely spam after decryption
- **Tkinter GUI** — key generation, encrypt/decrypt, and relay controls in one window

## Project structure

```
├── app/                  # Desktop application (GUI + crypto + spam detection)
│   ├── main.py           # Entry point
│   ├── gui.py            # Tkinter user interface
│   ├── RSA_algo.py       # Encrypt, decrypt, sign, verify
│   ├── key_manager.py    # RSA key pair generation
│   ├── steganography_lsb.py
│   ├── spam_detector.py
│   └── paths.py
├── net/                  # TCP relay server and clients
├── ml/                   # Trained spam model and training data
│   ├── spam_pipeline.joblib
│   ├── spam_sms.csv
│   └── notebooks/
├── assets/               # Bundled cover image for steganography
└── data/                 # Created at runtime (gitignored)
    ├── {username}/       # Per-user PEM keys
    ├── inbox/
    ├── outbox/
    └── stego/
```

## Requirements

- Python 3.10+
- Windows, macOS, or Linux

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/rsa-chat-messenger.git
cd rsa-chat-messenger
pip install -r requirements.txt
```

On first run, NLTK downloads `stopwords` and `wordnet` automatically for spam detection.

## Quick start

### 1. Launch the GUI

```bash
python app/main.py
```

### 2. Generate keys

1. Enter a username (e.g. `alice`).
2. Click **Generate Keys** — keys are saved under `data/alice/`.
3. Share `alice_public.pem` with contacts (never share the private key).

### 3. Send an encrypted message

1. Enter sender and recipient usernames.
2. Type your message.
3. Optionally enable **Sign message** or **Hide in stego image**.
4. Click **Encrypt** — output goes to `data/outbox/`.
5. Use **Send via relay** to push ciphertext to a remote user, or copy the outbox file manually.

### 4. Receive and decrypt

1. Download ciphertext via relay or place `encrypted_message.txt` in `data/inbox/`.
2. Enter your username and the sender's name.
3. Click **Decrypt** — spam detection runs on the plaintext automatically.

## Network relay

The relay moves ciphertext bytes between machines. It does **not** decrypt messages; end-to-end encryption stays on the clients.

### Simple relay (send / receive per request)

**Server** (machine reachable by both users):

```bash
python -m net.server --host 0.0.0.0 --port 65432
```

**Sender** — upload ciphertext to a channel (mailbox):

```bash
python -m net.client --host SERVER_IP --port 65432 send --channel bob --file data/outbox/encrypted_message.txt
```

**Receiver** — download ciphertext:

```bash
python -m net.client --host SERVER_IP --port 65432 recv --channel bob --out data/inbox/encrypted_message.txt
```

Allow TCP port `65432` through the host firewall.

### Full-duplex mode (persistent connection)

**Server:**

```bash
python -m net.duplex_server --host 0.0.0.0 --port 65432
```

**Client** (run on both machines):

```bash
python -m net.duplex_client --host SERVER_IP --port 65432 --channel bob --outdir data/inbox
```

Commands inside the duplex client:

| Command | Action |
|---------|--------|
| `/send path/to/file` | Upload ciphertext bytes |
| `/latest` | Pull the latest message once |
| `/quit` | Disconnect |

## Spam detection (optional)

After a message is decrypted, the app can run it through a trained SMS spam/ham classifier and show a warning with confidence. This is an extra feature on top of the cryptography and networking core.

The classifier loads `ml/spam_pipeline.joblib` at startup. To retrain it, open `ml/notebooks/sms-spam-detection.ipynb` and save the pipeline to `ml/spam_pipeline.joblib`.

Override the model path with an environment variable:

```bash
set SPAM_MODEL_PATH=C:\path\to\custom_model.joblib   # Windows
export SPAM_MODEL_PATH=/path/to/custom_model.joblib  # Linux/macOS
```

## Security notes

- **Private keys** (`*_private.pem`) are stored locally in `data/` and are gitignored. Never commit or share them.
- The TCP relay is a **transport only** — it sees encrypted bytes, not plaintext.
- Steganography hides data visually; it does not add cryptographic strength beyond the RSA layer.
- This is an **academic / course project** for learning cryptography and network security — not production-ready software. Review crypto and network settings before any real-world deployment.

## License

MIT License 
