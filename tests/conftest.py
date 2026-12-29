import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Keep tests hermetic: temp DB, fast token pacing, no cloud providers, dry-run SMS.
os.environ["CALLSHIELD_DB"] = str(Path(tempfile.mkdtemp(prefix="callshield-test-")) / "test.db")
os.environ["CALLSHIELD_TOKEN_DELAY_MS"] = "25"
os.environ["LLM_PROVIDER"] = "local"
for key in ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM_NUMBER", "FAMILY_ALERT_TO_NUMBER"):
    os.environ.pop(key, None)
