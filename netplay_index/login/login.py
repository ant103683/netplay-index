"""Handle login logic"""

import asyncio

from tornado.web import RequestHandler

import netplay_index.database as database
import netplay_index.settings as settings
import netplay_index.trusted_proxy as trusted_proxy
from netplay_index.login import throttle
from netplay_index.util import get_ip

# pylint: disable=W0223
class Logout(RequestHandler):
    """Logout handler"""

    def post(self):
        """Handle logouts"""
        self.clear_cookie("logged_in")
        self.render("logout.html", ajax=False)


def _session_cookie_kwargs():
    """Flags for the administrator session cookie.

    ``httponly`` keeps the session away from any script that ends up on the
    page, and ``samesite`` stops another site from riding an existing session.

    ``secure`` is the flag that can lock an operator out: a browser will not
    return a Secure cookie over plain HTTP. That is the correct behaviour, but
    it has to be a decision rather than a surprise, so ``post`` below refuses
    the login outright and says so instead of handing back a cookie the browser
    will silently drop.
    """
    return {
        "httponly": True,
        "samesite": "Strict",
        "secure": settings.COOKIE_SECURE,
    }


# pylint: disable=W0223
class Login(RequestHandler):
    """Handles login requests"""

    def get(self):
        """Handle login page"""
        if self.get_secure_cookie("logged_in"):
            view = self.get_argument("view", default="overview", strip=True)
            self.redirect("/admin/" + view)
            return

        self.render("login.html", ajax=False)

    async def post(self):
        """Handle login attempts"""

        username = self.get_argument("username", default=None, strip=True)
        password = self.get_argument("password", default=None, strip=True)

        ip = get_ip(self)

        wait = throttle.retry_after(ip)
        if wait:
            self.set_status(429)
            self.set_header("Retry-After", str(wait))
            self.render(
                "login.html",
                error="Too many failed attempts. Try again in a moment.",
                ajax=False,
            )
            return

        # The scheme is resolved through the trusted-proxy helper rather than
        # read straight off self.request.protocol: Tornado only ever sees the
        # last hop, which is plain HTTP when nginx terminates TLS and forwards
        # over loopback. Reading the raw attribute would refuse every login on
        # an HTTPS deployment -- the guard would fail closed forever instead of
        # protecting anything.
        if (
            settings.COOKIE_SECURE
            and trusted_proxy.get_request_scheme(self.request) != "https"
        ):
            # Fail closed, and loudly. Setting a Secure cookie over plain HTTP
            # produces a session the browser never sends back, which is
            # indistinguishable from a wrong password and wastes an afternoon
            # to diagnose.
            self.set_status(400)
            self.render(
                "login.html",
                error=(
                    "Refusing to sign in over plain HTTP. Serve the console "
                    "over HTTPS and have the proxy forward X-Forwarded-Proto, "
                    "or set COOKIE_SECURE=0 to accept the risk."
                ),
                ajax=False,
            )
            return

        # Non-blocking: a bare time.sleep() here stalls the whole IOLoop, so a
        # few concurrent attempts could freeze the lobby for every player.
        await asyncio.sleep(settings.LOGIN_ATTEMPT_DELAY)

        if database.check_login(username, password):
            throttle.reset(ip)
            self.set_secure_cookie("logged_in", username, **_session_cookie_kwargs())
            view = self.get_argument("view", default="overview", strip=True)
            self.redirect("/admin/" + view)
            return

        throttle.note_failure(ip)
        self.set_status(403)
        self.render("login.html", error="Login failed.", ajax=False)
