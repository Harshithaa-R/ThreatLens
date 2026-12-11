"""Runtime configuration (override with environment variables)."""
import os
from pathlib import Path

MODEL_PATH = Path(os.getenv("THREATLENS_MODEL", "models/threatlens.joblib"))
DB_PATH = Path(os.getenv("THREATLENS_DB", "threatlens.db"))
API_KEY = os.getenv("THREATLENS_API_KEY", "dev-key")
