"""Global Settings"""

import os

## API

# How long until timed-out sessions are cleaned up
SESSION_CLEANUP_DELAY = 30

# How long until sessions time out
SESSION_TIMEOUT_SECONDS = 15

# Valid regions for sessions
VALID_REGIONS = ["AF", "CN", "EA", "EU", "NA", "OC", "SA"]

# The maximum size transmitted string fields are allowed to have
SESSION_MAX_STRING_LENGTH = 64

# The maximum amount of sessions a single host can have simultaneously
MAXIMUM_SESSIONS_PER_HOST = 5

GEOIP_DATABASE_PATH = os.environ.get("GEOIP_DATABASE_PATH", "GeoLite2-Country.mmdb")
GEOIP_CITY_DATABASE_PATH = os.environ.get("GEOIP_CITY_DATABASE_PATH")
GEOIP_STATIC_MAP_PATH = os.environ.get("GEOIP_STATIC_MAP_PATH")
GEOIP_TIMEOUT_SECONDS = float(os.environ.get("GEOIP_TIMEOUT_SECONDS", "1.5"))
GEOIP_CACHE_TTL_SECONDS = int(
    os.environ.get("GEOIP_CACHE_TTL_SECONDS", str(14 * 24 * 60 * 60))
)

REGION_CATALOG_PATH = os.environ.get("REGION_CATALOG_PATH", "region_catalog.json")
REGION_OVERRIDES_PATH = os.environ.get(
    "REGION_OVERRIDES_PATH", "region_overrides.json"
)

_trusted_proxy_value = os.environ.get("TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128")
TRUSTED_PROXY_CIDRS = [
    value.strip() for value in _trusted_proxy_value.split(",") if value.strip()
]

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

## Login

# How long every single login attempt should take in seconds
LOGIN_ATTEMPT_DELAY = 1

# Send the administrator session cookie only over HTTPS.
#
# Leave this on wherever TLS terminates. Turning it off is a deliberate
# downgrade for a console that is still served in the clear: a browser will not
# return a Secure cookie over plain HTTP, so the session simply never
# establishes and every login looks like a wrong password.
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1"

# Failed administrator logins tolerated from one client IP inside the window
# below. Past that the IP is answered with 429 until the window rolls forward.
LOGIN_MAX_FAILURES = int(os.environ.get("LOGIN_MAX_FAILURES", "10"))
LOGIN_FAILURE_WINDOW_SECONDS = int(
    os.environ.get("LOGIN_FAILURE_WINDOW_SECONDS", "300")
)
