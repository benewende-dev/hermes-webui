"""Outio SSO — récepteur du jeton signé HMAC émis par Outio.

Outio (le portail parent) embarque ce WebUI en iframe et génère une URL
``/sso?token=<jeton>``. Le jeton est un mini-JWT signé HMAC-SHA256 (format
``header.payload.signature`` en base64url) :

    header  = {"alg": "HS256", "typ": "OUTIO-SSO"}
    payload = {"sub", "email", "role", "iat", "exp", "jti"}
    sig     = HMAC-SHA256("<h>.<p>", HERMES_SSO_SECRET)

Ici on VÉRIFIE ce jeton avec le secret partagé, puis (côté routes.py) on ouvre
une session WebUI locale — l'opérateur n'a donc pas à retaper le mot de passe
Hermes : c'est du SSO d'authentification.

⚠️ HermesWebUI est mono-opérateur (une session = tout le workspace). L'isolation
« un workspace par utilisateur Outio » se fait en déployant UNE INSTANCE PAR
TENANT. Pour verrouiller une instance à un seul utilisateur Outio, définir
``HERMES_WEBUI_SSO_ALLOWED_SUB`` = son id : le récepteur rejette alors tout jeton
dont ``sub`` diffère.

Env :
    HERMES_SSO_SECRET             secret partagé (== côté Outio), >= 32 caractères
    HERMES_WEBUI_SSO_ALLOWED_SUB  (optionnel) restreint à un userId Outio précis
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any


def _secret() -> str | None:
    """Secret partagé, ou None si non configuré / trop court (SSO désactivé)."""
    secret = os.getenv("HERMES_SSO_SECRET", "").strip()
    if len(secret) < 32:
        return None
    return secret


def is_outio_sso_enabled() -> bool:
    """True si le récepteur SSO Outio est configuré (secret présent)."""
    return _secret() is not None


def _b64url_decode(segment: str) -> bytes:
    """Décode un segment base64url (padding optionnel), façon JS ``base64UrlDecode``."""
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(raw: bytes) -> str:
    """Encode en base64url SANS padding, façon JS ``base64UrlEncode``."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def verify_outio_sso_token(token: str) -> dict[str, Any] | None:
    """Vérifie le jeton Outio. Retourne le payload si valide, sinon None.

    Contrôles : format 3 parties · signature HMAC time-safe · ``typ`` attendu ·
    ``exp`` non expiré · ``iat`` pas dans le futur (tolérance d'horloge 60 s) ·
    (optionnel) ``sub`` == HERMES_WEBUI_SSO_ALLOWED_SUB.
    """
    secret = _secret()
    if not secret or not token:
        return None

    parts = token.split(".")
    if len(parts) != 3:
        return None
    h_seg, p_seg, sig_seg = parts

    expected = _b64url_encode(
        hmac.new(secret.encode(), f"{h_seg}.{p_seg}".encode(), hashlib.sha256).digest()
    )
    # Comparaison à temps constant.
    if not hmac.compare_digest(sig_seg, expected):
        return None

    try:
        header = json.loads(_b64url_decode(h_seg).decode("utf-8"))
        payload = json.loads(_b64url_decode(p_seg).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None

    if not isinstance(payload, dict) or header.get("typ") != "OUTIO-SSO":
        return None

    now = int(time.time())
    exp = payload.get("exp")
    iat = payload.get("iat")
    if not isinstance(exp, (int, float)) or exp < now:
        return None
    if not isinstance(iat, (int, float)) or iat > now + 60:
        return None

    allowed_sub = os.getenv("HERMES_WEBUI_SSO_ALLOWED_SUB", "").strip()
    if allowed_sub and str(payload.get("sub", "")) != allowed_sub:
        return None

    return payload
