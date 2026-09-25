"""Session region normalization and GeoIP resolution"""

import json
import logging
import re
import time
from dataclasses import dataclass

import netplay_index.database as database
import netplay_index.settings as settings
from netplay_index.geoip import build_geoip_providers
from netplay_index.trusted_proxy import is_public_ip

LOGGER = logging.getLogger(__name__)


def _normalize_alias(value):
    if value is None:
        return None

    return (
        "".join(str(value).strip().casefold().split()).replace("-", "").replace("_", "")
    )


@dataclass
class RegionResolution:
    region: str
    region_display: str | None
    region_raw: str | None
    region_source: str
    region_confidence: float | None
    resolved_at: int
    resolved_provider: str | None
    requester_public_ip: str | None
    geoip_cache_hit: bool


class RegionCatalog:
    """Catalog of canonical region identifiers and aliases"""

    def __init__(self, payload):
        self.default_unknown = payload.get("default_unknown", "unknown")
        self._regions = {}
        self._alias_map = {}

        for region in payload.get("regions", []):
            region_id = region["id"]
            self._regions[region_id] = {
                "id": region_id,
                "display": region.get("display"),
            }

            self._alias_map[_normalize_alias(region_id)] = region_id
            for alias in region.get("aliases", []):
                self._alias_map[_normalize_alias(alias)] = region_id

        if self.default_unknown not in self._regions:
            self._regions[self.default_unknown] = {
                "id": self.default_unknown,
                "display": "未知",
            }
            self._alias_map[
                _normalize_alias(self.default_unknown)
            ] = self.default_unknown

    def match_alias(self, value):
        normalized = _normalize_alias(value)
        if normalized is None:
            return None
        return self._alias_map.get(normalized)

    def get_display(self, region_id):
        region = self._regions.get(region_id)
        if region is None:
            return None
        return region.get("display")

    def is_valid_region(self, region_id):
        return region_id in self._regions


class RegionOverrides:
    """Manual override rules with highest priority"""

    def __init__(self, payload):
        self.by_request_ip = payload.get("by_request_ip", {})
        self.by_server_id = payload.get("by_server_id", {})
        self.by_room_name = payload.get("by_room_name", [])

    def match(self, request_ip, server_id, room_name):
        if request_ip and request_ip in self.by_request_ip:
            return self.by_request_ip[request_ip]

        if server_id and server_id in self.by_server_id:
            return self.by_server_id[server_id]

        for rule in self.by_room_name:
            pattern = rule.get("match")
            match_type = rule.get("type", "exact")
            region = rule.get("region")

            if not pattern or not region:
                continue

            if match_type == "exact" and room_name == pattern:
                return region
            if match_type == "contains" and pattern.casefold() in room_name.casefold():
                return region
            if match_type == "regex":
                try:
                    if re.search(pattern, room_name, flags=re.IGNORECASE):
                        return region
                except re.error:
                    LOGGER.warning(
                        "Ignoring invalid room-name override regex %r", pattern
                    )

        return None


class RegionResolver:
    """Resolve canonical region IDs for sessions"""

    def __init__(self, catalog_path, overrides_path):
        self._catalog = self._load_catalog(catalog_path)
        self._overrides = self._load_overrides(overrides_path)
        self._providers = build_geoip_providers()

    def _load_catalog(self, path):
        with open(path, "r", encoding="utf-8") as handle:
            return RegionCatalog(json.load(handle))

    def _load_overrides(self, path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return RegionOverrides(json.load(handle))
        except FileNotFoundError:
            return RegionOverrides({})

    def normalize_filter_region(self, value):
        normalized = self._catalog.match_alias(value)
        if normalized is None:
            return value
        return normalized

    def _build_resolution(
        self,
        session,
        request_public_ip,
        region,
        source,
        provider,
        confidence,
        cache_hit=False,
    ):
        resolved_at = int(time.time())
        region_display = self._catalog.get_display(region)

        return RegionResolution(
            region=region,
            region_display=region_display,
            region_raw=session.get("region_raw"),
            region_source=source,
            region_confidence=confidence,
            resolved_at=resolved_at,
            resolved_provider=provider,
            requester_public_ip=request_public_ip,
            geoip_cache_hit=cache_hit,
        )

    def _apply_override(self, session, request_public_ip):
        override_region = self._overrides.match(
            request_public_ip, session.get("server_id"), session.get("name", "")
        )
        if override_region is None:
            return None

        if not self._catalog.is_valid_region(override_region):
            LOGGER.warning(
                "Override resolved to unknown region id=%r, falling back to %r",
                override_region,
                self._catalog.default_unknown,
            )
            override_region = self._catalog.default_unknown

        LOGGER.info(
            "Region override matched name=%r request_ip=%s server_id=%r region=%s",
            session.get("name"),
            request_public_ip,
            session.get("server_id"),
            override_region,
        )

        return self._build_resolution(
            session,
            request_public_ip,
            override_region,
            "override",
            "manual_override",
            1.0,
        )

    def _apply_geoip_provider(self, ip, session, request_public_ip, source):
        for provider in self._providers:
            try:
                lookup = provider.lookup(ip)
            except Exception as exc:  # pragma: no cover
                LOGGER.warning(
                    "GeoIP provider %s failed for ip=%s: %s",
                    provider.name,
                    ip,
                    exc,
                )
                continue

            if lookup is None:
                continue

            for alias_candidate in lookup.alias_candidates:
                region = self._catalog.match_alias(alias_candidate)
                if region is None:
                    continue

                resolution = self._build_resolution(
                    session,
                    request_public_ip,
                    region,
                    source,
                    lookup.provider,
                    lookup.confidence,
                )

                now = int(time.time())
                database.geoip_cache_upsert(
                    ip=ip,
                    region=resolution.region,
                    region_display=resolution.region_display,
                    source=source,
                    provider=lookup.provider,
                    updated_at=now,
                    expires_at=now + settings.GEOIP_CACHE_TTL_SECONDS,
                )
                return resolution

        return None

    def _apply_cache(self, ip, session, request_public_ip):
        now = int(time.time())
        cache_entry = database.geoip_cache_get(ip, now=now)
        if cache_entry is None:
            return None

        region = cache_entry["region"]
        if not self._catalog.is_valid_region(region):
            return None

        return self._build_resolution(
            session,
            request_public_ip,
            region,
            "cache",
            cache_entry["provider"],
            0.95,
            cache_hit=True,
        )

    def _apply_region_alias(self, session, request_public_ip):
        region = self._catalog.match_alias(session.get("region_raw"))
        if region is None:
            return None

        return self._build_resolution(
            session, request_public_ip, region, "alias", "region_raw_alias", 0.4
        )

    def resolve(self, session, request_public_ip):
        override_resolution = self._apply_override(session, request_public_ip)
        if override_resolution is not None:
            return override_resolution

        if request_public_ip:
            cache_resolution = self._apply_cache(
                request_public_ip, session, request_public_ip
            )
            if cache_resolution is not None:
                return cache_resolution

            provider_resolution = self._apply_geoip_provider(
                request_public_ip, session, request_public_ip, "geoip_request_ip"
            )
            if provider_resolution is not None:
                return provider_resolution

        server_id = session.get("server_id")
        if session.get("method") == "direct" and is_public_ip(server_id):
            provider_resolution = self._apply_geoip_provider(
                server_id, session, request_public_ip, "geoip_server_id"
            )
            if provider_resolution is not None:
                return provider_resolution

        alias_resolution = self._apply_region_alias(session, request_public_ip)
        if alias_resolution is not None:
            return alias_resolution

        return self._build_resolution(
            session,
            request_public_ip,
            self._catalog.default_unknown,
            "unknown",
            None,
            0.0,
        )


_RESOLVER = None


def reload_resolver():
    """Reload the shared resolver from settings"""
    global _RESOLVER
    _RESOLVER = RegionResolver(
        settings.REGION_CATALOG_PATH, settings.REGION_OVERRIDES_PATH
    )
    return _RESOLVER


def get_resolver():
    """Return the shared resolver"""
    if _RESOLVER is None:
        return reload_resolver()
    return _RESOLVER
