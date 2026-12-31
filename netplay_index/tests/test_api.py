"""Checks whether the API functions properly"""

import json
from unittest.mock import patch

import tornado.util
from tornado.testing import gen_test

from netplay_index.tests.base import NetPlayIndexTest
import netplay_index.sessions as sessions
import netplay_index.region_resolver as region_resolver
import netplay_index.settings as settings
import netplay_index.database as database


class BadRequestTest(NetPlayIndexTest):
    @gen_test
    def test_bad_version(self):
        """Bad version"""

        yield self.bad_request(
            400, "BAD_VERSION", {"request": self.get_url("/v666/list")}
        )

    @gen_test
    def test_bad_action(self):
        """Bad action"""

        yield self.bad_request(
            404, "BAD_ACTION", {"request": self.get_url("/v0/not_a_real_action")}
        )

    @gen_test
    def test_banned(self):
        """Banned"""
        for entry in database.bans_get():
            if entry[0] == "3.3.3.3":
                database.ban_remove("3.3.3.3")
                break

        database.ban_add("3.3.3.3", "test_user", "test")

        yield self.bad_request(
            403,
            "HOST_BANNED",
            {"request": self.get_url("/v0/list"), "headers": {"X-Real-IP": "3.3.3.3"}},
        )

        database.ban_remove("3.3.3.3")


class ListTest(NetPlayIndexTest):
    """Tests for /list"""

    @gen_test
    def test_valid_request(self):
        response = yield self.http_client.fetch(
            self.get_url(
                "/v0/list?netplay_version=1001&name=server&region=guangdong&version=5.0-666&password=1&in_game=0&game=some"
            )
        )
        self.assertEqual(response.code, 200)

        body = json.loads(response.body)

        self.assertEqual(body["status"], "OK")

    @gen_test
    def test_bad_request(self):
        yield self.bad_request(
            400,
            "PARSE_ERROR",
            {
                "request": self.get_url(
                    "/v0/list?netplay_version=1001&name=foo&region=guangdong&version=5.0-666&password=bad&in_game=bad&game=foo"
                )
            },
        )


class DedicatedAddressTest(NetPlayIndexTest):
    def test_public_v4_uses_proxy_policy_not_query(self):
        response = self.fetch(
            "/v0/address?ip=1.1.1.1", headers={"X-Real-IP": "8.8.8.8"}
        )
        self.assertEqual(
            json.loads(response.body),
            {"status": "OK", "ipv4": "8.8.8.8", "room_limit": 128},
        )
        self.assertIn("no-store", response.headers["Cache-Control"])
        mapped = self.fetch("/v0/address", headers={"X-Real-IP": "::ffff:8.8.4.4"})
        self.assertEqual(json.loads(mapped.body)["ipv4"], "8.8.4.4")
        for ip in [
            "127.0.0.1",
            "10.1.1.2",
            "100.64.1.1",
            "::ffff:10.0.0.1",
            "2606:4700:4700::1111",
            "ff02::1",
            "224.0.0.1",
        ]:
            response = self.fetch("/v0/address", headers={"X-Real-IP": ip})
            self.assertIsNone(json.loads(response.body)["ipv4"])
            self.assertEqual(json.loads(response.body)["status"], "NO_PUBLIC_IPV4")

    def test_untrusted_forwarder_cannot_supply_public_address(self):
        from netplay_index import trusted_proxy

        self.addCleanup(trusted_proxy.reload_extractor)
        with patch.object(settings, "TRUSTED_PROXY_CIDRS", []):
            trusted_proxy.reload_extractor()
            response = self.fetch("/v0/address", headers={"X-Forwarded-For": "8.8.8.8"})
            self.assertIsNone(json.loads(response.body)["ipv4"])


class SessionAddTest(NetPlayIndexTest):
    """Tests for session/add"""

    def build_url(
        self,
        name="test",
        region="广东",
        game="None",
        in_game="1",
        password="1",
        player_count="10",
        server_id="1",
        method="direct",
        port="2626",
    ):
        """Return URL for testing purposes"""
        return self.get_url(
            "/v0/session/add?netplay_version=1001&name={}&region={}&game={}&in_game={}&password={}&player_count={}&server_id={}&version=5.0-666&method={}&port={}".format(
                name,
                region,
                game,
                in_game,
                password,
                player_count,
                server_id,
                method,
                port,
            )
        )

    @gen_test
    def test_bad_requests(self):
        """Bad requests"""

        # MISSING_PARAMETER
        yield self.bad_request(
            400, "MISSING_PARAMETER", {"request": self.get_url("/v0/session/add")}
        )

        # PARSE_ERROR
        yield self.bad_request(
            400, "PARSE_ERROR", {"request": self.build_url(in_game="yes")}
        )

        # BAD_PORT
        yield self.bad_request(
            400, "BAD_PORT", {"request": self.build_url(port="123456")}
        )

        # BAD_METHOD
        yield self.bad_request(
            400, "BAD_METHOD", {"request": self.build_url(method="magic")}
        )

        # BAD_ORIGIN
        yield self.bad_request(
            403,
            "BAD_ORIGIN",
            {"request": self.build_url(), "headers": {"Origin": "bad.origin"}},
        )

        # BAD_PARAMETER_LENGTH
        yield self.bad_request(
            400,
            "BAD_PARAMETER_LENGTH",
            {
                "request": self.build_url(
                    name="A" * (settings.SESSION_MAX_STRING_LENGTH + 1)
                )
            },
        )

        # BLACKLISTED_WORD
        for entry in database.blacklist_get():
            if entry[0] == "nasty":
                database.blacklist_remove("nasty")
                break

        database.blacklist_add("nasty", "test_user", "it's a bad word")

        yield self.bad_request(
            400, "BLACKLISTED_WORD", {"request": self.build_url(name="a+nasty+name")}
        )

        database.blacklist_remove("nasty")

    @gen_test
    def test_simulation_versions(self):
        for version in ["", "1000", "1001.0", "01001", "65536", "1001&netplay_version=1002"]:
            for url in (self.build_url(), self.get_url("/v0/list?netplay_version=1001")):
                yield self.bad_request(
                    400,
                    "BAD_NETPLAY_VERSION",
                    {"request": url.replace("netplay_version=1001", "netplay_version=" + version)},
                )
        yield self.bad_request(400, "BAD_NETPLAY_VERSION", {"request": self.get_url("/v0/list")})
        for label, number in [("1.0.9", 1001), ("1.0.10", 1001), ("1.0.9", 1002)]:
            url = self.build_url().replace("5.0-666", label).replace(
                "netplay_version=1001", f"netplay_version={number}"
            )
            yield self.http_client.fetch(url)
        response = yield self.http_client.fetch(self.get_url("/v0/list?netplay_version=1001"))
        rooms = json.loads(response.body)["sessions"]
        self.assertEqual({r["version"] for r in rooms}, {"1.0.9", "1.0.10"})
        self.assertEqual([r["netplay_version"] for r in rooms], [1001, 1001])

    @gen_test
    def test_max_sessions(self):
        """A single server can list the full room plan, up to the shared cap."""
        for index in range(settings.MAXIMUM_SESSIONS_PER_HOST):
            response = yield self.http_client.fetch(
                self.build_url(name=f"BT3-{index + 1}", port=2626 + index),
                headers={"X-Real-IP": "1.1.1.1"},
            )
            self.assertEqual(response.code, 200)

            body = json.loads(response.body)
            self.assertEqual(body["status"], "OK")

        yield self.bad_request(
            429,
            "TOO_MANY_SESSIONS",
            {"request": self.build_url(), "headers": {"X-Real-IP": "1.1.1.1"}},
        )
        other = yield self.http_client.fetch(
            self.build_url(), headers={"X-Real-IP": "8.8.4.4"}
        )
        self.assertEqual(json.loads(other.body)["status"], "OK")

    @gen_test
    def test_request_ip_geoip_resolution(self):
        response = yield self.http_client.fetch(
            self.build_url(region="CN", server_id="NOT_AN_IP", method="traversal"),
            headers={"X-Real-IP": "1.1.1.1"},
        )
        self.assertEqual(response.code, 200)

        body = json.loads(response.body)
        session = sessions.get_entry(body["secret"])

        self.assertEqual(session["region"], "guangdong")
        self.assertEqual(session["region_raw"], "CN")
        self.assertEqual(session["region_display"], "广东")
        self.assertEqual(session["region_source"], "geoip_request_ip")
        self.assertEqual(session["requester_public_ip"], "1.1.1.1")

    @gen_test
    def test_direct_password_room_uses_request_ip(self):
        response = yield self.http_client.fetch(
            self.build_url(
                region="EA",
                server_id="ENCRYPTED_SERVER_ID",
                method="direct",
                password="1",
            ),
            headers={"X-Real-IP": "1.1.1.1"},
        )
        self.assertEqual(response.code, 200)

        body = json.loads(response.body)
        session = sessions.get_entry(body["secret"])

        self.assertEqual(session["region"], "guangdong")
        self.assertEqual(session["region_source"], "geoip_request_ip")
        self.assertTrue(session["password"])

    @gen_test
    def test_request_ip_override_wins(self):
        response = yield self.http_client.fetch(
            self.build_url(region="广东", server_id="8.8.8.8"),
            headers={"X-Real-IP": "5.5.5.5"},
        )
        self.assertEqual(response.code, 200)

        body = json.loads(response.body)
        session = sessions.get_entry(body["secret"])
        self.assertEqual(session["region"], "shanghai")
        self.assertEqual(session["region_source"], "override")

    @gen_test
    def test_direct_server_id_geoip_fallback(self):
        response = yield self.http_client.fetch(
            self.build_url(region="EA", server_id="8.8.8.8", method="direct")
        )
        self.assertEqual(response.code, 200)

        body = json.loads(response.body)
        session = sessions.get_entry(body["secret"])
        self.assertEqual(session["region"], "beijing")
        self.assertEqual(session["region_source"], "geoip_server_id")

    @gen_test
    def test_alias_and_unknown_fallback(self):
        alias_response = yield self.http_client.fetch(self.build_url(region="广东"))
        self.assertEqual(alias_response.code, 200)
        alias_body = json.loads(alias_response.body)
        alias_session = sessions.get_entry(alias_body["secret"])
        self.assertEqual(alias_session["region"], "guangdong")
        self.assertEqual(alias_session["region_source"], "alias")

        unknown_response = yield self.http_client.fetch(self.build_url(region="CN"))
        self.assertEqual(unknown_response.code, 200)
        unknown_body = json.loads(unknown_response.body)
        unknown_session = sessions.get_entry(unknown_body["secret"])
        self.assertEqual(unknown_session["region"], "unknown")
        self.assertEqual(unknown_session["region_source"], "unknown")

        numeric_response = yield self.http_client.fetch(self.build_url(region="5"))
        self.assertEqual(numeric_response.code, 200)
        numeric_body = json.loads(numeric_response.body)
        numeric_session = sessions.get_entry(numeric_body["secret"])
        self.assertEqual(numeric_session["region"], "unknown")
        self.assertEqual(numeric_session["region_source"], "unknown")

    @gen_test
    def test_geoip_failure_still_allows_publish(self):
        old_static_map_path = settings.GEOIP_STATIC_MAP_PATH
        settings.GEOIP_STATIC_MAP_PATH = None
        region_resolver.reload_resolver()

        try:
            response = yield self.http_client.fetch(
                self.build_url(region="EA", server_id="NOT_AN_IP", method="traversal"),
                headers={"X-Real-IP": "9.9.9.9"},
            )
        finally:
            settings.GEOIP_STATIC_MAP_PATH = old_static_map_path
            region_resolver.reload_resolver()

        self.assertEqual(response.code, 200)
        body = json.loads(response.body)
        session = sessions.get_entry(body["secret"])
        self.assertEqual(session["region"], "unknown")
        self.assertEqual(session["region_source"], "unknown")

    @gen_test
    def test_list_keeps_compat_fields_and_filters(self):
        add_response = yield self.http_client.fetch(
            self.build_url(region="CN", password="1"),
            headers={"X-Real-IP": "2.2.2.2"},
        )
        self.assertEqual(add_response.code, 200)

        list_response = yield self.http_client.fetch(
            self.get_url("/v0/list?netplay_version=1001&version=5.0-666&password=1&region=shanghai")
        )
        self.assertEqual(list_response.code, 200)

        body = json.loads(list_response.body)
        self.assertEqual(body["status"], "OK")
        self.assertGreaterEqual(len(body["sessions"]), 1)

        matching_session = None
        for session in body["sessions"]:
            if session["name"] == "test":
                matching_session = session
                break

        self.assertIsNotNone(matching_session)
        self.assertEqual(matching_session["region"], "shanghai")
        self.assertEqual(matching_session["region_display"], "上海")
        self.assertNotIn("requester_public_ip", matching_session)


class SessionActiveTest(NetPlayIndexTest):
    """Tests for session/active"""

    @gen_test
    def test_bad_requests(self):
        """Bad requests"""

        # BAD_SESSION
        yield self.bad_request(
            400, "BAD_SESSION", {"request": self.get_url("/v0/session/active")}
        )

        # PARSE_ERROR
        secret = sessions.add_entry(self.generate_session(), "127.0.0.1")

        yield self.bad_request(
            400,
            "PARSE_ERROR",
            {
                "request": self.get_url(
                    "/v0/session/active?secret=" + secret + "&player_count=bad"
                )
            },
        )

        # BLACKLISTED_WORD
        for entry in database.blacklist_get():
            if entry[0] == "nasty":
                database.blacklist_remove("nasty")
                break

        database.blacklist_add("nasty", "test_user", "it's a bad word")

        yield self.bad_request(
            400,
            "BLACKLISTED_WORD",
            {
                "request": self.get_url(
                    "/v0/session/active?secret=" + secret + "&game=a+nasty+word"
                )
            },
        )

        database.blacklist_remove("nasty")

    @gen_test
    def test_valid_request(self):
        """Valid request"""
        # Add faux session
        secret = sessions.add_entry(self.generate_session(), "127.0.0.1")

        response = yield self.http_client.fetch(
            self.get_url(
                "/v0/session/active?secret={}&player_count=10&game=foo&in_game=1".format(
                    secret
                )
            )
        )
        self.assertEqual(response.code, 200)

        body = json.loads(response.body)

        self.assertEqual(body["status"], "OK")

    @gen_test
    def test_unknown_region_can_be_backfilled(self):
        session = self.generate_session()
        session["region"] = "unknown"
        session["region_raw"] = "CN"
        session["region_source"] = "unknown"
        session["region_display"] = "未知"
        secret = sessions.add_entry(session, "127.0.0.1")

        response = yield self.http_client.fetch(
            self.get_url(
                "/v0/session/active?secret={}&player_count=10&game=foo&in_game=1".format(
                    secret
                )
            ),
            headers={"X-Real-IP": "1.1.1.1"},
        )
        self.assertEqual(response.code, 200)

        updated = sessions.get_entry(secret)
        self.assertEqual(updated["region"], "guangdong")
        self.assertEqual(updated["region_source"], "geoip_request_ip")


class SessionRemoveTest(NetPlayIndexTest):
    """Tests for session/remove"""

    @gen_test
    def test_bad_request(self):
        """Bad request"""

        yield self.bad_request(
            400, "BAD_SESSION", {"request": self.get_url("/v0/session/remove")}
        )

    @gen_test
    def test_valid_request(self):
        """Valid request"""

        # Add faux session
        secret = sessions.add_entry(self.generate_session(), "127.0.0.1")

        response = yield self.http_client.fetch(
            self.get_url("/v0/session/remove?secret={}".format(secret))
        )
        self.assertEqual(response.code, 200)

        body = json.loads(response.body)

        self.assertEqual(body["status"], "OK")
