"""Anonymous Apple signup field validation; never submit registration or verification."""
import json
from urllib.parse import urlencode

from bs4 import BeautifulSoup

from .email_validation import _unique_object
from .mailbox_contracts import http_issue, valid_token
from .models import Status
from .provider_contracts import has_service_error

PORTAL = "https://account.apple.com"
IDENTITY = "https://appleid.apple.com"


def _script(text, identifier):
    nodes = BeautifulSoup(text, "html.parser").find_all(id=identifier)
    if len(nodes) != 1 or nodes[0].name != "script":
        raise ValueError("Missing or ambiguous Apple setup data")
    # The current frontend removes these escaped apostrophes before JSON.parse.
    value = json.loads(nodes[0].get_text().replace("\\'", "'"), object_pairs_hook=_unique_object)
    if not isinstance(value, dict) or has_service_error(value):
        raise ValueError("Invalid Apple setup data")
    return value


def _token(data, key):
    value = data.get(key) if isinstance(data, dict) else None
    if not valid_token(value):
        raise ValueError("Invalid Apple setup token")
    return value


async def prepare(request):
    """Return validation headers or a failed prerequisite, using one caller session.

    ``request`` performs GET without redirects and returns a response. All URLs
    are fixed provider origins: neither setup JSON nor HTML selects a destination.
    No identifier is sent until all three prerequisites succeed.
    """
    headers = {"User-Agent": "Mozilla/5.0", "Accept": "application/json"}
    code = None
    try:
        response = await request(PORTAL + "/account", headers=headers | {"Accept": "*/*"})
        code = response.status_code
        issue, reason = http_issue(code, response.headers, response.text)
        if issue is not None:
            return None, (issue, reason, code)
        scnt = _token(_script(response.text, "app_config"), "scnt")
        response = await request(PORTAL + "/bootstrap/portal", headers=headers | {
            "Referer": PORTAL + "/account", "X-Apple-I-Request-Context": "ca", "scnt": scnt})
        code = response.status_code
        issue, reason = http_issue(code, response.headers, response.text)
        if issue is not None:
            return None, (issue, reason, code)
        boot = json.loads(response.text, object_pairs_hook=_unique_object)
        if not isinstance(boot, dict) or has_service_error(boot):
            raise ValueError("Invalid Apple bootstrap")
        key = _token(boot, "serviceKey")
        widget = IDENTITY + "/widget/account/?" + urlencode({
            "roleType": "Agent", "lv": "0.4.3", "widgetKey": key, "v": "3", "appContext": "account"})
        response = await request(widget, headers=headers | {"Accept": "*/*"})
        code = response.status_code
        issue, reason = http_issue(code, response.headers, response.text)
        if issue is not None:
            return None, (issue, reason, code)
        data = _script(response.text, "boot_args").get("direct")
        if (not isinstance(data, dict) or has_service_error(data)
                or data.get("origin") != IDENTITY or _token(data, "widgetKey") != key):
            raise ValueError("Unbound Apple widget")
        return headers | {"Content-Type": "application/json", "Origin": IDENTITY,
                          "Referer": widget, "scnt": _token(data, "scnt"),
                          "X-Apple-ID-Session-Id": _token(data, "sessionId"), "X-Apple-Widget-Key": key,
                          "X-Apple-I-Request-Context": "account"}, None
    except (ValueError, TypeError, KeyError):
        return None, (Status.UNKNOWN, "Apple sign-up validation prerequisites are missing or ambiguous.", code)
