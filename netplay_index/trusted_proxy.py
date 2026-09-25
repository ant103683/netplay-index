"""Trusted proxy IP extraction helpers"""

import ipaddress

import netplay_index.settings as settings


def _parse_ip(value):
    if value is None:
        return None

    if value == "localhost":
        value = "127.0.0.1"

    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def _is_public_ip(ip):
    return ip.is_global


class TrustedProxyIpExtractor:
    """Extract client IPs while only trusting configured proxies"""

    def __init__(self, trusted_proxy_cidrs):
        self._trusted_networks = []

        for cidr in trusted_proxy_cidrs:
            try:
                self._trusted_networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                continue

    def _is_trusted_proxy(self, remote_ip):
        return any(remote_ip in network for network in self._trusted_networks)

    def _extract_from_x_forwarded_for(self, header_value, require_public):
        if header_value is None:
            return None

        for value in header_value.split(","):
            parsed_ip = _parse_ip(value)
            if parsed_ip is None:
                continue
            if require_public and not _is_public_ip(parsed_ip):
                continue
            return parsed_ip.compressed

        return None

    def _extract_from_header(self, header_value, require_public):
        parsed_ip = _parse_ip(header_value)
        if parsed_ip is None:
            return None
        if require_public and not _is_public_ip(parsed_ip):
            return None
        return parsed_ip.compressed

    def extract(self, request, require_public=False):
        """Return the trusted client IP or None"""
        remote_ip = _parse_ip(request.remote_ip)

        if remote_ip is not None and self._is_trusted_proxy(remote_ip):
            header_candidates = [
                self._extract_from_header(
                    request.headers.get("CF-Connecting-IP"), require_public
                ),
                self._extract_from_x_forwarded_for(
                    request.headers.get("X-Forwarded-For"), require_public
                ),
                self._extract_from_header(
                    request.headers.get("X-Real-IP"), require_public
                ),
            ]

            for value in header_candidates:
                if value is not None:
                    return value

        if remote_ip is None:
            return None

        if require_public and not _is_public_ip(remote_ip):
            return None

        return remote_ip.compressed

    def extract_scheme(self, request):
        """Return the scheme the client actually used.

        ``request.protocol`` only describes the last hop into Tornado. When a
        reverse proxy terminates TLS and forwards over loopback, that hop is
        plain HTTP even though the browser used HTTPS, so the forwarded header
        is the only source of truth -- and it may only be believed when the
        immediate peer is a configured proxy. Same rule as the client IP
        extraction above, and for the same reason: an untrusted caller must not
        be able to talk its way into a trusted state by adding a header.

        Tornado's own ``xheaders=True`` would do part of this, but it also
        switches on unconditional ``X-Forwarded-For`` handling, which would let
        a caller forge its address and slip past the per-IP session and login
        limits. Resolving the scheme here keeps that decision in one place.
        """
        remote_ip = _parse_ip(request.remote_ip)

        if remote_ip is not None and self._is_trusted_proxy(remote_ip):
            forwarded = request.headers.get("X-Forwarded-Proto")
            if forwarded:
                # Leftmost entry is the original client's scheme.
                scheme = forwarded.split(",")[0].strip().lower()
                if scheme in ("http", "https"):
                    return scheme

        return request.protocol


_EXTRACTOR = None


def reload_extractor():
    """Reload the shared extractor from settings"""
    global _EXTRACTOR
    _EXTRACTOR = TrustedProxyIpExtractor(settings.TRUSTED_PROXY_CIDRS)
    return _EXTRACTOR


def get_extractor():
    """Return the shared extractor"""
    if _EXTRACTOR is None:
        return reload_extractor()
    return _EXTRACTOR


def get_client_ip(request):
    """Return the best trusted client IP, public or private"""
    return get_extractor().extract(request, require_public=False)


def get_trusted_public_ip(request):
    """Return the trusted public client IP or None"""
    return get_extractor().extract(request, require_public=True)


def get_request_scheme(request):
    """Return the scheme the client used, honouring proxies only when trusted"""
    return get_extractor().extract_scheme(request)


def is_public_ip(value):
    """Return True when the value is a syntactically valid public IP"""
    parsed_ip = _parse_ip(value)
    if parsed_ip is None:
        return False
    return _is_public_ip(parsed_ip)
