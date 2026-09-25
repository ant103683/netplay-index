"""Tests for the admin interface"""

from bs4 import BeautifulSoup

import tornado.util
from tornado.testing import gen_test

from netplay_index.tests.base import NetPlayIndexTest

import netplay_index.database as database
import netplay_index.sessions as sessions
import netplay_index.settings as settings
import netplay_index.trusted_proxy as trusted_proxy
from netplay_index.login import throttle


def _get_xsrf(body, action):
    soup = BeautifulSoup(body, "html.parser")

    return (
        soup.find(name="input", attrs={"name": "action", "value": action})
        .find_parent("form")
        .find(attrs={"name": "_xsrf"})["value"]
    )


class LoginTest(NetPlayIndexTest):
    """Test for the login page"""

    @gen_test
    def test_get(self):
        response = yield self.http_client.fetch(self.get_url("/login"))
        self.assertEqual(response.code, 200)

    @gen_test
    def test_redirect(self):
        cookie = yield self.login()

        response = yield self.http_client.fetch(
            self.get_url("/login?view=overview"), headers={"Cookie": cookie}
        )
        self.assertEqual(response.code, 200)

        database.delete_login("test_user")

    @gen_test
    def test_post(self):
        yield self.login()

        database.delete_login("test_user")


class LogoutTest(NetPlayIndexTest):
    """Test for the logout page"""

    @gen_test
    def test_post(self):
        cookie = yield self.login()

        xsrf_response = yield self.http_client.fetch(
            self.get_url("/admin/overview"),
            headers={"Cookie": cookie},
            follow_redirects=False,
        )

        soup = BeautifulSoup(xsrf_response.body, "html.parser")
        xsrf = soup.find(name="form", attrs={"action": "/logout"}).find(
            attrs={"name": "_xsrf"}
        )["value"]

        xsrf = soup.find(attrs={"name": "_xsrf"})["value"]

        cookie = xsrf_response.headers["Set-Cookie"]

        response = yield self.http_client.fetch(
            self.get_url("/logout"),
            method="POST",
            headers={"Cookie": cookie},
            body="_xsrf={}".format(xsrf),
        )
        self.assertEqual(response.code, 200)

        database.delete_login("test_user")

    @gen_test
    def test_post_bad(self):
        yield self.login(bad_pw=True)
        yield self.login(bad_login=True)


class AdminBaseTest(NetPlayIndexTest):
    """Test AdminHandler functionality"""

    @gen_test
    def test_get_redirect(self):
        response = None
        try:
            response = yield self.http_client.fetch(
                self.get_url("/admin/overview"), follow_redirects=False
            )
        except tornado.httpclient.HTTPClientError as e:
            self.assertEqual(e.code, 302)

        self.assertEqual(response, None)

    @gen_test
    def test_post_redirect(self):
        login_cookie = yield self.login()

        get = yield self.http_client.fetch(
            self.get_url("/admin/server_list"),
            headers={"Cookie": login_cookie},
            follow_redirects=False,
        )

        self.assertEqual(get.code, 200)

        xsrf = _get_xsrf(get.body, "session_remove")

        response = None

        try:
            response = yield self.http_client.fetch(
                self.get_url("/admin/server_list"),
                headers={"Cookie": get.headers["Set-Cookie"]},
                body="_xsrf=" + xsrf,
                method="POST",
                follow_redirects=False,
            )
        except tornado.httpclient.HTTPClientError as e:
            self.assertEqual(e.code, 302)

        self.assertEqual(response, None)

    @gen_test
    def test_ajax(self):
        response = yield self.http_client.fetch(
            self.get_url("/admin/overview?ajax=1"), follow_redirects=False
        )

        self.assertEqual(response.code, 200)
        self.assertEqual(response.body, b"ERROR")

        login_cookie = yield self.login()

        response = yield self.http_client.fetch(
            self.get_url("/admin/overview?ajax=1"),
            headers={"Cookie": login_cookie},
            follow_redirects=False,
        )

        self.assertEqual(response.code, 200)
        self.assertNotEqual(response.body, b"ERROR")

    @gen_test
    def test_xsrf(self):
        response = None
        try:
            response = yield self.http_client.fetch(
                self.get_url("/admin/overview"),
                follow_redirects=False,
                method="POST",
                body="",
            )
        except tornado.httpclient.HTTPClientError as e:
            self.assertEqual(e.code, 403)

        self.assertEqual(response, None)


class AdminOverviewTest(NetPlayIndexTest):
    """Test for /admin/overview"""

    @gen_test
    def test_get(self):
        cookie = yield self.login()

        response = yield self.http_client.fetch(
            self.get_url("/admin/overview"),
            headers={"Cookie": cookie},
            follow_redirects=False,
        )
        self.assertEqual(response.code, 200)

        database.delete_login("test_user")


class AdminServerListTest(NetPlayIndexTest):
    """Test for /admin/server_list"""

    @gen_test
    def test_get(self):

        cookie = yield self.login()

        response = yield self.http_client.fetch(
            self.get_url("/admin/server_list"),
            headers={"Cookie": cookie},
            follow_redirects=False,
        )
        self.assertEqual(response.code, 200)

        database.delete_login("test_user")

    @gen_test
    def test_post(self):
        login_cookie = yield self.login()

        get = yield self.http_client.fetch(
            self.get_url("/admin/server_list"),
            headers={"Cookie": login_cookie},
            follow_redirects=False,
        )

        self.assertEqual(get.code, 200)

        xsrf = _get_xsrf(get.body, "session_remove")

        cookie = login_cookie + ";" + get.headers["Set-Cookie"]

        secret = list(sessions.get_all().keys())[0]

        post = yield self.http_client.fetch(
            self.get_url("/admin/server_list"),
            headers={"Cookie": cookie},
            follow_redirects=False,
            method="POST",
            body="_xsrf={}&action=session_remove&secret={}".format(xsrf, secret),
        )

        self.assertEqual(post.code, 200)

        database.delete_login("test_user")


class AdminBlacklistTest(NetPlayIndexTest):
    """Test for /admin/blacklist"""

    @gen_test
    def test_get(self):
        cookie = yield self.login()

        response = yield self.http_client.fetch(
            self.get_url("/admin/blacklist"),
            headers={"Cookie": cookie},
            follow_redirects=False,
        )
        self.assertEqual(response.code, 200)

        database.delete_login("test_user")

    @gen_test
    def test_post(self):
        login_cookie = yield self.login()

        get = yield self.http_client.fetch(
            self.get_url("/admin/blacklist"),
            headers={"Cookie": login_cookie},
            follow_redirects=False,
        )
        self.assertEqual(get.code, 200)

        xsrf = _get_xsrf(get.body, "blacklist_add")

        cookie = login_cookie + ";" + get.headers["Set-Cookie"]

        post = yield self.http_client.fetch(
            self.get_url("/admin/blacklist"),
            headers={"Cookie": cookie},
            method="POST",
            body="_xsrf={}&action=blacklist_add&word=test&reason=test".format(xsrf),
            follow_redirects=False,
        )
        self.assertEqual(post.code, 200)

        xsrf = _get_xsrf(post.body, "blacklist_remove")

        cookie = login_cookie + ";" + get.headers["Set-Cookie"]

        post = yield self.http_client.fetch(
            self.get_url("/admin/blacklist"),
            headers={"Cookie": cookie},
            method="POST",
            body="_xsrf={}&action=blacklist_remove&word=test".format(xsrf),
            follow_redirects=False,
        )
        self.assertEqual(post.code, 200)

        database.delete_login("test_user")


class AdminUserManagementTest(NetPlayIndexTest):
    """Test for /admin/user_management"""

    @gen_test
    def test_get(self):
        cookie = yield self.login()

        response = yield self.http_client.fetch(
            self.get_url("/admin/user_management"),
            headers={"Cookie": cookie},
            follow_redirects=False,
        )
        self.assertEqual(response.code, 200)

        database.delete_login("test_user")

    @gen_test
    def test_post(self):
        login_cookie = yield self.login()

        get = yield self.http_client.fetch(
            self.get_url("/admin/user_management"),
            headers={"Cookie": login_cookie},
            follow_redirects=False,
        )
        self.assertEqual(get.code, 200)

        xsrf = _get_xsrf(get.body, "create_user")

        cookie = login_cookie + ";" + get.headers["Set-Cookie"]

        post = yield self.http_client.fetch(
            self.get_url("/admin/user_management"),
            headers={"Cookie": cookie},
            method="POST",
            body="_xsrf={}&action=create_user&username=test-user2&password=b&sysop=1".format(
                xsrf
            ),
            follow_redirects=False,
        )
        self.assertEqual(post.code, 200)

        xsrf = _get_xsrf(post.body, "change_password")

        cookie = login_cookie + ";" + get.headers["Set-Cookie"]

        post = yield self.http_client.fetch(
            self.get_url("/admin/user_management"),
            headers={"Cookie": cookie},
            method="POST",
            body="_xsrf={}&action=change_password&username=test-user2&password=test".format(
                xsrf
            ),
            follow_redirects=False,
        )
        self.assertEqual(post.code, 200)

        xsrf = _get_xsrf(post.body, "delete_user")

        cookie = login_cookie + ";" + get.headers["Set-Cookie"]

        post = yield self.http_client.fetch(
            self.get_url("/admin/user_management"),
            headers={"Cookie": cookie},
            method="POST",
            body="_xsrf={}&action=delete_user&username=test-user2".format(xsrf),
            follow_redirects=False,
        )
        self.assertEqual(post.code, 200)

        database.delete_login("test_user")


class AdminBansTest(NetPlayIndexTest):
    """Test for /admin/bans"""

    @gen_test
    def test_get(self):
        cookie = yield self.login()

        response = yield self.http_client.fetch(
            self.get_url("/admin/bans"),
            headers={"Cookie": cookie},
            follow_redirects=False,
        )
        self.assertEqual(response.code, 200)

        database.delete_login("test_user")

    @gen_test
    def test_post(self):
        login_cookie = yield self.login()

        get = yield self.http_client.fetch(
            self.get_url("/admin/bans"),
            headers={"Cookie": login_cookie},
            follow_redirects=False,
        )
        self.assertEqual(get.code, 200)

        xsrf = _get_xsrf(get.body, "ban_add")

        cookie = login_cookie + ";" + get.headers["Set-Cookie"]

        post = yield self.http_client.fetch(
            self.get_url("/admin/bans"),
            headers={"Cookie": cookie},
            method="POST",
            body="_xsrf={}&action=ban_add&host=test&reason=test".format(xsrf),
            follow_redirects=False,
        )
        self.assertEqual(post.code, 200)

        xsrf = _get_xsrf(post.body, "ban_remove")

        cookie = login_cookie + ";" + get.headers["Set-Cookie"]

        post = yield self.http_client.fetch(
            self.get_url("/admin/bans"),
            headers={"Cookie": cookie},
            method="POST",
            body="_xsrf={}&action=ban_remove&host=test".format(xsrf),
            follow_redirects=False,
        )
        self.assertEqual(post.code, 200)

        database.delete_login("test_user")


class LoginHardeningTest(NetPlayIndexTest):
    """Session cookie flags and failed-attempt throttling"""

    @staticmethod
    def _xsrf(body):
        return BeautifulSoup(body, "html.parser").find(attrs={"name": "_xsrf"})["value"]

    async def _attempt(self, username, password, extra_headers=None):
        """Post one login attempt and hand back the raw response."""
        page = await self.http_client.fetch(self.get_url("/login"))
        xsrf = self._xsrf(page.body)
        headers = {"Cookie": "_xsrf={}".format(xsrf)}
        headers.update(extra_headers or {})
        return await self.http_client.fetch(
            self.get_url("/login"),
            method="POST",
            follow_redirects=False,
            raise_error=False,
            headers=headers,
            body="_xsrf={}&username={}&password={}".format(xsrf, username, password),
        )

    @staticmethod
    def _session_cookie(response):
        for value in response.headers.get_list("Set-Cookie"):
            if value.startswith("logged_in="):
                return value
        return None

    @gen_test
    def test_session_cookie_carries_hardening_flags(self):
        database.add_login("flag_user", "abc", sysop=True)

        response = yield self._attempt("flag_user", "abc")
        self.assertEqual(response.code, 302)

        cookie = self._session_cookie(response)
        self.assertIsNotNone(cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

        database.delete_login("flag_user")

    @gen_test
    def test_repeated_failures_are_throttled(self):
        database.add_login("throttle_user", "abc", sysop=True)
        original = settings.LOGIN_MAX_FAILURES
        settings.LOGIN_MAX_FAILURES = 3
        try:
            for _ in range(3):
                response = yield self._attempt("throttle_user", "wrong")
                self.assertEqual(response.code, 403)

            response = yield self._attempt("throttle_user", "wrong")
            self.assertEqual(response.code, 429)
            self.assertIn("Retry-After", response.headers)

            # The right password is refused too while the window is open.
            response = yield self._attempt("throttle_user", "abc")
            self.assertEqual(response.code, 429)
        finally:
            settings.LOGIN_MAX_FAILURES = original
            throttle.clear_all()
            database.delete_login("throttle_user")

    @gen_test
    def test_a_successful_login_clears_the_failure_count(self):
        database.add_login("reset_user", "abc", sysop=True)
        original = settings.LOGIN_MAX_FAILURES
        settings.LOGIN_MAX_FAILURES = 3
        try:
            for _ in range(2):
                response = yield self._attempt("reset_user", "wrong")
                self.assertEqual(response.code, 403)

            response = yield self._attempt("reset_user", "abc")
            self.assertEqual(response.code, 302)

            # The counter is back to zero, so two more failures stay under the cap.
            for _ in range(2):
                response = yield self._attempt("reset_user", "wrong")
                self.assertEqual(response.code, 403)
        finally:
            settings.LOGIN_MAX_FAILURES = original
            throttle.clear_all()
            database.delete_login("reset_user")

    @gen_test
    def test_cleartext_login_is_refused_when_cookie_secure_is_on(self):
        database.add_login("cleartext_user", "abc", sysop=True)
        settings.COOKIE_SECURE = True
        try:
            response = yield self._attempt("cleartext_user", "abc")
            self.assertEqual(response.code, 400)
            self.assertIn(b"plain HTTP", response.body)
        finally:
            settings.COOKIE_SECURE = False
            database.delete_login("cleartext_user")

    @gen_test
    def test_a_trusted_proxy_may_assert_https(self):
        """TLS terminated by nginx must not look like a cleartext login.

        Tornado only sees the loopback hop, which is plain HTTP, so without
        honouring X-Forwarded-Proto from a trusted peer the guard above would
        refuse every login on an HTTPS deployment.
        """
        database.add_login("proxied_user", "abc", sysop=True)
        settings.COOKIE_SECURE = True
        # tests/base.py already trusts 127.0.0.1, which is where the client connects from
        try:
            response = yield self._attempt(
                "proxied_user", "abc", {"X-Forwarded-Proto": "https"}
            )
            self.assertEqual(response.code, 302)

            cookie = self._session_cookie(response)
            self.assertIsNotNone(cookie)
            self.assertIn("Secure", cookie)
        finally:
            settings.COOKIE_SECURE = False
            database.delete_login("proxied_user")

    @gen_test
    def test_an_untrusted_peer_cannot_assert_https(self):
        """A caller outside TRUSTED_PROXY_CIDRS gets no say in the scheme."""
        database.add_login("spoofing_user", "abc", sysop=True)
        settings.COOKIE_SECURE = True
        original = settings.TRUSTED_PROXY_CIDRS
        # 127.0.0.1, where the test client connects from, is no longer trusted.
        settings.TRUSTED_PROXY_CIDRS = ["10.0.0.0/8"]
        trusted_proxy.reload_extractor()
        try:
            response = yield self._attempt(
                "spoofing_user", "abc", {"X-Forwarded-Proto": "https"}
            )
            self.assertEqual(response.code, 400)
            self.assertIn(b"plain HTTP", response.body)
        finally:
            settings.TRUSTED_PROXY_CIDRS = original
            trusted_proxy.reload_extractor()
            settings.COOKIE_SECURE = False
            database.delete_login("spoofing_user")
