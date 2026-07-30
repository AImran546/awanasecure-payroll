"""Trusting the platform's reverse proxy, but only when told to.

Every service runs behind a TLS terminator in production, so Flask sees plain
HTTP and would mark session cookies insecure and build http:// URLs unless it
reads X-Forwarded-Proto. Werkzeug's ProxyFix does that.

It is off by default on purpose. X-Forwarded-* headers are trivially spoofable
by anything that can reach the socket directly, so enabling ProxyFix on a
service that is *not* behind a proxy lets a caller claim any client IP and any
scheme -- which would poison rate limiting, audit records and cookie flags at
once. TRUSTED_PROXY_HOPS names how many proxies actually sit in front, so the
setting is a deliberate statement about the deployment rather than a default.
"""

from __future__ import annotations

import os

from werkzeug.middleware.proxy_fix import ProxyFix


def trusted_proxy_hops(variable: str = "TRUSTED_PROXY_HOPS") -> int:
    raw = (os.environ.get(variable) or "").strip()
    if raw == "":
        return 0
    try:
        hops = int(raw)
    except ValueError as exc:
        raise RuntimeError(
            f"{variable} must be an integer number of proxy hops, got {raw!r}."
        ) from exc
    if hops < 0:
        raise RuntimeError(f"{variable} cannot be negative.")
    return hops


def apply_proxy_fix(app, *, variable: str = "TRUSTED_PROXY_HOPS") -> int:
    """Wraps ``app.wsgi_app`` when TRUSTED_PROXY_HOPS says a proxy is present.

    Returns the number of hops trusted, so a caller can log it: "how many
    proxies does this process believe are in front of it" is the sort of thing
    that should be visible at start-up rather than inferred from behaviour.
    """
    hops = trusted_proxy_hops(variable)
    if hops == 0:
        return 0

    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=hops,
        x_proto=hops,
        x_host=hops,
        x_port=0,
        x_prefix=0,
    )
    return hops
