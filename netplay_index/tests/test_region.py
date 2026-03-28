"""Region resolver and trusted proxy tests"""

from unittest import TestCase

from tornado.httputil import HTTPHeaders
from tornado.httputil import HTTPServerRequest

import netplay_index.database as database
import netplay_index.region_resolver as region_resolver
import netplay_index.settings as settings
from netplay_index.trusted_proxy import get_trusted_public_ip, reload_extractor


class TrustedProxyExtractorTest(TestCase):
    def setUp(self):
        database.initialize()
        settings.TRUSTED_PROXY_CIDRS = ["127.0.0.1/32", "10.0.0.0/8"]
        reload_extractor()

    def _build_request(self, remote_ip, **headers):
        request = HTTPServerRequest(method="GET", uri="/v0/list")
        request.remote_ip = remote_ip
        request.headers = HTTPHeaders(headers)
        return request

    def test_only_trusted_proxy_headers_are_honored(self):
        trusted_request = self._build_request(
            "127.0.0.1", **{"X-Forwarded-For": "1.1.1.1, 127.0.0.1"}
        )
        self.assertEqual(get_trusted_public_ip(trusted_request), "1.1.1.1")

        untrusted_request = self._build_request(
            "203.0.113.20", **{"X-Forwarded-For": "1.1.1.1, 127.0.0.1"}
        )
        self.assertIsNone(get_trusted_public_ip(untrusted_request))


class GeoIpCacheTest(TestCase):
    def test_geoip_cache_round_trip(self):
        database.initialize()
        database.geoip_cache_upsert(
            ip="11.11.11.11",
            region="guangdong",
            region_display="广东",
            source="geoip_request_ip",
            provider="static_map",
            updated_at=100,
            expires_at=200,
        )

        cache_entry = database.geoip_cache_get("11.11.11.11", now=150)
        self.assertIsNotNone(cache_entry)
        self.assertEqual(cache_entry["region"], "guangdong")

        expired = database.geoip_cache_get("11.11.11.11", now=250)
        self.assertIsNone(expired)


class RegionFilterNormalizationTest(TestCase):
    def test_region_filter_alias_is_normalized(self):
        database.initialize()
        settings.REGION_CATALOG_PATH = "testdata/region_catalog.json"
        settings.REGION_OVERRIDES_PATH = "testdata/region_overrides.json"
        settings.GEOIP_STATIC_MAP_PATH = "testdata/geoip_static_map.json"
        resolver = region_resolver.reload_resolver()
        self.assertEqual(resolver.normalize_filter_region("广东省"), "guangdong")
