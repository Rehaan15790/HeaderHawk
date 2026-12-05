from ..findings import finding
from ..net import PROBE_ORIGIN


def check_cors(h):
    acao = h.get("Access-Control-Allow-Origin", "").strip()
    creds = h.get("Access-Control-Allow-Credentials", "").strip().lower() == "true"
    if acao == PROBE_ORIGIN:
        return [finding("HH-CORS-001" if creds else "HH-CORS-002")]
    if acao == "null":
        return [finding("HH-CORS-003")]
    if acao == "*":
        return [finding("HH-CORS-004" if creds else "HH-CORS-005")]
    return []
