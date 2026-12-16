from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
GENERATED_DIR = DATA_DIR / "generated"
TAMPERED_DIR = DATA_DIR / "tampered"
ORIGINALS_DIR = DATA_DIR / "originals"

VIGILANCE_API_BASE = os.getenv("VIGILANCE_API_BASE", "http://127.0.0.1:8000/api")
VIGILANCE_WEB_BASE = os.getenv("VIGILANCE_WEB_BASE", "http://127.0.0.1:5173")
GENERATOR_CORS = ["http://localhost:5174", "http://127.0.0.1:5174", "http://localhost:5175", "http://127.0.0.1:5175", "https://vigilance-generator-frontend-txf3.onrender.com"]

for p in (GENERATED_DIR, TAMPERED_DIR, ORIGINALS_DIR):
    p.mkdir(parents=True, exist_ok=True)
