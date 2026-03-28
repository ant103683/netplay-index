"""Utility class"""

import geoip2.database
import geoip2.errors
import random

import netplay_index.settings as settings
from netplay_index.trusted_proxy import get_client_ip, get_trusted_public_ip

SECRET_KEY_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
SECRET_KEY_LENGTH = 10


def get_ip_region(ip):
    try:
        with geoip2.database.Reader(settings.GEOIP_DATABASE_PATH) as reader:
            iso_code = reader.country(ip).country.iso_code

            if iso_code is None:
                return None

            return iso_code.lower()
    except (FileNotFoundError, geoip2.errors.AddressNotFoundError, ValueError):
        return None


def generate_secret():
    """Generate secret string from a pool of characters"""
    secret = ""

    for _ in range(0, SECRET_KEY_LENGTH):
        secret += random.choice(SECRET_KEY_CHARACTERS)

    return secret


def check_origin(handler):
    """Check whether we got a cross-origin request"""
    origin = handler.request.headers.get("Origin")

    if origin is None:
        return True

    return origin == handler.request.headers.get("Host")


def get_ip(handler):
    """Get the trusted client IP, even when behind a proxy"""
    return get_client_ip(handler.request)


def get_public_ip(handler):
    """Get the trusted public client IP or None"""
    return get_trusted_public_ip(handler.request)
