from ..findings import finding
from ..net import PROBE_ORIGIN

ALLOWLIST_FIX = "Compare the request's Origin against a fixed list of trusted sites, and never copy it back unchecked."


def check_cors(h):
    acao = h.get("Access-Control-Allow-Origin", "").strip()
    creds = h.get("Access-Control-Allow-Credentials", "").strip().lower() == "true"
    if acao == PROBE_ORIGIN:
        if creds:
            return [finding("cors", "high", "CORS reflects any Origin with credentials: any website can read data as the logged-in user",
                            ALLOWLIST_FIX)]
        return [finding("cors", "medium", "CORS reflects any Origin: any website can read these responses", ALLOWLIST_FIX)]
    if acao == "null":
        return [finding("cors", "medium", "CORS allows the 'null' origin, which sandboxed iframes can use",
                        "Never allow `null`. List the real origins that need access instead.")]
    if acao == "*" and creds:
        return [finding("cors", "medium", "CORS sends '*' together with credentials (misconfigured)",
                        "Remove `Access-Control-Allow-Credentials`, or replace `*` with a list of trusted origins.")]
    if acao == "*":
        return [finding("cors", "info", "CORS allows any origin to read public responses (fine for public APIs)")]
    return []
