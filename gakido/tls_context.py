"""TLS verification settings for the pure-Python path."""

from __future__ import annotations

import ssl

Verify = bool | str
Cert = str | tuple[str, str]


def create_context(verify: Verify = True, cert: Cert | None = None) -> ssl.SSLContext:
    """
    Create a client context.

    ``verify`` is a bool or the path of a CA bundle that replaces the system
    roots. ``cert`` is a PEM file with a client certificate and its key, or a
    ``(cert, key)`` pair of paths.
    """
    if isinstance(verify, str):
        context = ssl.create_default_context(cafile=verify)
    else:
        context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if cert:
        cert_file, key_file = (cert, None) if isinstance(cert, str) else cert
        context.load_cert_chain(cert_file, key_file)
    return context
