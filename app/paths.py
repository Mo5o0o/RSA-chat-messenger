from __future__ import annotations

from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = APP_DIR.parent

# Runtime data: keys, inbox, outbox (created on first use, gitignored)
DATA_DIR = PROJECT_ROOT / "data"

# Bundled static assets shipped with the repo
ASSETS_DIR = PROJECT_ROOT / "assets"

# Alias used by crypto modules
CHAT_DIR = DATA_DIR
