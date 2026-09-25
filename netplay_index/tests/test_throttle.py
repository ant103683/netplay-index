"""Tests for the per-IP login failure throttle"""

import unittest
from unittest import mock

import netplay_index.settings as settings
from netplay_index.login import throttle


class ThrottleTest(unittest.TestCase):
    """The throttle is pure bookkeeping, so it needs no HTTP server"""

    def setUp(self):
        throttle.clear_all()
        self._max_failures = settings.LOGIN_MAX_FAILURES
        self._window = settings.LOGIN_FAILURE_WINDOW_SECONDS
        self._max_ips = throttle.MAX_TRACKED_IPS

    def tearDown(self):
        settings.LOGIN_MAX_FAILURES = self._max_failures
        settings.LOGIN_FAILURE_WINDOW_SECONDS = self._window
        throttle.MAX_TRACKED_IPS = self._max_ips
        throttle.clear_all()

    def test_an_unseen_address_may_attempt(self):
        self.assertEqual(throttle.retry_after("10.0.0.1"), 0)

    def test_failures_below_the_cap_are_not_throttled(self):
        settings.LOGIN_MAX_FAILURES = 3

        for _ in range(2):
            throttle.note_failure("10.0.0.1")

        self.assertEqual(throttle.retry_after("10.0.0.1"), 0)

    def test_reaching_the_cap_returns_a_retry_after(self):
        settings.LOGIN_MAX_FAILURES = 3

        for _ in range(3):
            throttle.note_failure("10.0.0.1")

        self.assertGreater(throttle.retry_after("10.0.0.1"), 0)

    def test_the_throttle_is_scoped_to_one_address(self):
        settings.LOGIN_MAX_FAILURES = 3

        for _ in range(3):
            throttle.note_failure("10.0.0.1")

        self.assertGreater(throttle.retry_after("10.0.0.1"), 0)
        self.assertEqual(throttle.retry_after("10.0.0.2"), 0)

    def test_a_success_clears_the_address(self):
        settings.LOGIN_MAX_FAILURES = 3

        for _ in range(3):
            throttle.note_failure("10.0.0.1")

        throttle.reset("10.0.0.1")

        self.assertEqual(throttle.retry_after("10.0.0.1"), 0)

    def test_failures_age_out_of_the_window(self):
        settings.LOGIN_MAX_FAILURES = 3
        settings.LOGIN_FAILURE_WINDOW_SECONDS = 60

        now = 1000.0
        with mock.patch("netplay_index.login.throttle.time.time", return_value=now):
            for _ in range(3):
                throttle.note_failure("10.0.0.1")

            self.assertGreater(throttle.retry_after("10.0.0.1"), 0)

        with mock.patch(
            "netplay_index.login.throttle.time.time",
            return_value=now + settings.LOGIN_FAILURE_WINDOW_SECONDS + 1,
        ):
            self.assertEqual(throttle.retry_after("10.0.0.1"), 0)

    def test_an_empty_address_is_ignored(self):
        settings.LOGIN_MAX_FAILURES = 1

        throttle.note_failure(None)
        throttle.note_failure("")

        self.assertEqual(throttle.retry_after(None), 0)
        self.assertEqual(throttle.retry_after(""), 0)

    def test_the_table_stays_bounded_under_many_addresses(self):
        """A burst from thousands of addresses must not grow the dict forever."""
        throttle.MAX_TRACKED_IPS = 5

        for index in range(100):
            throttle.note_failure("10.0.0.{}".format(index))

        self.assertLessEqual(len(throttle._FAILURES), throttle.MAX_TRACKED_IPS)

    def test_sweeping_keeps_the_most_recent_addresses(self):
        """The addresses dropped first are the ones that stopped trying."""
        throttle.MAX_TRACKED_IPS = 5

        for index in range(5):
            throttle.note_failure("10.0.0.{}".format(index))

        throttle.note_failure("10.0.0.99")

        self.assertIn("10.0.0.99", throttle._FAILURES)
        self.assertNotIn("10.0.0.0", throttle._FAILURES)
