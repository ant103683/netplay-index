"""GeoIP provider abstractions"""

import json
from dataclasses import dataclass

import geoip2.database
import geoip2.errors

import netplay_index.settings as settings


@dataclass
class GeoIpLookup:
    alias_candidates: list[str]
    provider: str
    provider_display: str | None = None
    confidence: float | None = None
    country_code: str | None = None


class GeoIpProvider:
    """Base class for GeoIP providers"""

    name = "unknown"

    def lookup(self, ip):
        raise NotImplementedError


class StaticGeoIpProvider(GeoIpProvider):
    """Optional JSON-backed provider useful for local deployments and tests"""

    name = "static_map"

    def __init__(self, path):
        self._entries = {}
        with open(path, "r", encoding="utf-8") as handle:
            raw_entries = json.load(handle)

        for ip, value in raw_entries.items():
            if isinstance(value, str):
                self._entries[ip] = {
                    "aliases": [value],
                    "display": None,
                    "confidence": 1.0,
                    "country_code": None,
                }
                continue

            aliases = list(value.get("aliases", []))
            if value.get("region") is not None:
                aliases.insert(0, value["region"])

            self._entries[ip] = {
                "aliases": aliases,
                "display": value.get("display"),
                "confidence": value.get("confidence", 1.0),
                "country_code": value.get("country_code"),
            }

    def lookup(self, ip):
        entry = self._entries.get(ip)
        if entry is None:
            return None

        return GeoIpLookup(
            alias_candidates=entry["aliases"],
            provider=self.name,
            provider_display=entry["display"],
            confidence=entry["confidence"],
            country_code=entry["country_code"],
        )


class MaxMindCityGeoIpProvider(GeoIpProvider):
    """GeoIP provider backed by a local MaxMind City database"""

    name = "maxmind_city"

    def __init__(self, path):
        self._reader = geoip2.database.Reader(path)

    def lookup(self, ip):
        try:
            response = self._reader.city(ip)
        except (geoip2.errors.AddressNotFoundError, ValueError):
            return None

        candidates = []
        subdivision = response.subdivisions.most_specific
        if subdivision.iso_code:
            candidates.append(subdivision.iso_code)
        if subdivision.name:
            candidates.append(subdivision.name)
        for value in subdivision.names.values():
            candidates.append(value)

        if response.city.name:
            candidates.append(response.city.name)
        for value in response.city.names.values():
            candidates.append(value)

        if response.country.iso_code:
            candidates.append(response.country.iso_code)

        if not candidates:
            return None

        display = subdivision.names.get("zh-CN") or subdivision.name
        country_code = response.country.iso_code

        return GeoIpLookup(
            alias_candidates=candidates,
            provider=self.name,
            provider_display=display,
            confidence=0.9,
            country_code=country_code.lower() if country_code else None,
        )


def build_geoip_providers():
    """Build provider chain from current settings"""
    providers = []

    if settings.GEOIP_STATIC_MAP_PATH:
        try:
            providers.append(StaticGeoIpProvider(settings.GEOIP_STATIC_MAP_PATH))
        except FileNotFoundError:
            pass

    if settings.GEOIP_CITY_DATABASE_PATH:
        try:
            providers.append(
                MaxMindCityGeoIpProvider(settings.GEOIP_CITY_DATABASE_PATH)
            )
        except FileNotFoundError:
            pass

    return providers
