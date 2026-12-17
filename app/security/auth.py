import hashlib
import hmac
import os
from pathlib import Path


ALLOWED_EXTENSIONS = {".py", ".java", ".js"}


def sanitize_submission_path(base_dir: Path, requested_filename: str) -> Path:
    """Prevents path traversal and Zip Slip when saving submitted files."""
    clean_name = Path(requested_filename).name
    if Path(clean_name).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file extension for {clean_name}")
    target = (base_dir / clean_name).resolve()
    if not str(target).startswith(str(base_dir.resolve())):
        raise ValueError("Path traversal attempt detected")
    return target


def verify_n8n_hmac(payload_bytes: bytes, signature_header: str) -> bool:
    """Verifies HMAC-SHA256 signature on inbound n8n/webhook requests."""
    secret = os.getenv("N8N_WEBHOOK_HMAC_SECRET", "change-me-hmac-secret").encode()
    expected = hmac.new(secret, payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())
