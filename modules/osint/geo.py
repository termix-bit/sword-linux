"""IP geolocation through public HTTPS services (the address is sent to the provider)."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Optional

from core import httpclient as http


@dataclass(frozen=True)
class GeoResult:
    ip: str
    country: str
    city: str
    isp: str
    provider: str

    def text(self) -> str:
        return f"IP: {self.ip}\nCountry: {self.country}\nCity: {self.city}\nISP: {self.isp}\nProvider: {self.provider}"


def _clean(value) -> str:
    return str(value) if value not in (None, "") else "N/A"


def parse_ip_api(data, ip: str) -> GeoResult:
    if not isinstance(data, dict) or data.get("status") != "success":
        message = data.get("message") if isinstance(data, dict) else None
        raise http.HttpError(f"ip-api.com: {message or 'no result'}")
    return GeoResult(_clean(data.get("query") or ip), _clean(data.get("country")), _clean(data.get("city")),
                     _clean(data.get("isp")), "ip-api.com")


def parse_ipwho(data, ip: str) -> GeoResult:
    if not isinstance(data, dict) or data.get("success") is False:
        message = data.get("message") if isinstance(data, dict) else None
        raise http.HttpError(f"ipwho.is: {message or 'no result'}")
    connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    return GeoResult(_clean(data.get("ip") or ip), _clean(data.get("country")), _clean(data.get("city")),
                     _clean(connection.get("isp") or connection.get("org")), "ipwho.is")


PROVIDERS = (
    ("ip-api.com", "https://ip-api.com/json/{ip}", parse_ip_api),
    ("ipwho.is", "https://ipwho.is/{ip}", parse_ipwho),
)


def is_public(ip: str) -> bool:
    address = ipaddress.ip_address(ip)
    return address.is_global


def lookup(ip: str, fetch=http.fetch_json) -> tuple:
    """Try each provider in turn. Returns (GeoResult or None, [problem, ...])."""
    problems = []
    for name, template, parser in PROVIDERS:
        try:
            return parser(fetch(template.format(ip=ip)), ip), problems
        except http.HttpError as exc:
            problems.append(f"{name}: {exc}" if not str(exc).startswith(name) else str(exc))
    return None, problems
