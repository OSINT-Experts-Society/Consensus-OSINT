"""Prerequisites and explicit duplicate messages for retained email validation.

Offline response contracts are not proof of current provider availability.
"""
import json
from urllib.parse import parse_qs, urlsplit

from bs4 import BeautifulSoup

from .mailbox_contracts import http_issue, valid_token
from .models import Status
from .provider_contracts import has_service_error


def csrf_setup(response, provider):
    status, reason = http_issue(response.status_code, response.headers, response.text)
    if status is not None:
        return None, (status, {}, reason)
    soup = BeautifulSoup(response.text, "html.parser")
    tokens = [tag.get("content") for tag in soup.find_all("meta", attrs={"name": "csrf-token"})
              if not tag.find_parent(["template", "noscript"])]
    if len(tokens) != 1 or not valid_token(tokens[0]):
        return None, (Status.UNKNOWN, {}, f"{provider} lookup prerequisite is missing or ambiguous; no email was submitted.")
    return tokens[0], None


def _unique_object(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError("Duplicate response field")
        data[key] = value
    return data


def duplicate_message(response, message):
    status, reason = http_issue(response.status_code, response.headers, response.text)
    if status is not None:
        return status, {}, reason
    unknown = (Status.UNKNOWN, {}, "No unambiguous duplicate-email message; account status is unknown.")
    body = response.text.strip()
    try:
        data = json.loads(body, object_pairs_hook=_unique_object)
    except (TypeError, ValueError):
        data = body
    if isinstance(data, dict) and set(data) == {"error"}:
        data = data["error"]
    # Whole explicit messages only. Script/example fragments and successful
    # submissions do not establish presence or absence of an existing account.
    if isinstance(data, str) and data == message:
        return Status.FOUND, {}, None
    return unknown


def archive_token(response):
    """Public, target-free CSRF setup for Archive's field-only check."""
    status, reason = http_issue(response.status_code, response.headers, response.text)
    if status is not None:
        return None, (status, {}, reason)
    try:
        data = json.loads(response.text, object_pairs_hook=_unique_object)
    except (TypeError, ValueError):
        data = None
    value = data.get("value") if isinstance(data, dict) else None
    if (isinstance(data, dict) and data.get("success") is True and not has_service_error(data)
            and isinstance(value, dict) and not has_service_error(value) and valid_token(value.get("token"))):
        return value["token"], None
    return None, (Status.UNKNOWN, {}, "Archive CSRF setup failed; no email check was submitted.")


def archive_outcome(response, email):
    status, reason = http_issue(response.status_code, response.headers, response.text, accepted=(200, 400))
    if status is not None:
        return status, {}, reason
    unknown = (Status.UNKNOWN, {}, "No recognised, email-bound Archive validation result.")
    try:
        data = json.loads(response.text, object_pairs_hook=_unique_object)
    except (TypeError, ValueError):
        return unknown
    if response.status_code == 200 and isinstance(data, dict) and set(data) == {"success"} and data["success"] is True:
        return Status.NOT_FOUND, {}, None
    if (response.status_code != 400 or not isinstance(data, dict) or set(data) != {"success", "error"}
            or data["success"] is not False or not isinstance(data["error"], str)):
        return unknown
    page = BeautifulSoup(data["error"], "html.parser")
    message = f"{email} (or an alias) is already taken. Click here if this is your email."
    links = page.find_all("a", href=True)
    if page.get_text(" ", strip=True).casefold() != message.casefold() or len(links) != 1:
        return unknown
    try:
        target = urlsplit(links[0]["href"])
        params = parse_qs(target.query)
    except ValueError:
        return unknown
    if (target.scheme not in ("", "https") or target.netloc not in ("", "archive.org")
            or target.path != "/account/login" or target.fragment
            or params.get("username") != [email]):
        return unknown
    return Status.FOUND, {"scope": "Internet Archive email or alias availability"}, None


def treehouse_outcome(response):
    """The current email field validator explicitly distinguishes availability."""
    status, reason = http_issue(response.status_code, response.headers, response.text, accepted=(200, 400, 422))
    if status is not None:
        return status, {}, reason
    try:
        data = json.loads(response.text, object_pairs_hook=_unique_object)
    except (TypeError, ValueError):
        data = response.text.strip()
    if response.status_code == 200 and isinstance(data, dict) and set(data) == {"success"} and data["success"] is True:
        return Status.NOT_FOUND, {}, None
    if data == "that email address is taken." or data == {"error": "that email address is taken."}:
        return Status.FOUND, {}, None
    return Status.UNKNOWN, {}, "No recognised Treehouse email validation response."
