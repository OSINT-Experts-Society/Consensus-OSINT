"""Provider-specific responses verified during the December email comparison."""
import json
import re

from .email_validation import _unique_object
from .mailbox_contracts import http_issue
from .models import Status
from .provider_contracts import has_service_error


def outcome(response, site, email):
    unknown = (Status.UNKNOWN, {}, "No supported account-specific lookup response")
    try:
        data = json.loads(response.text, object_pairs_hook=_unique_object)
    except (TypeError, ValueError):
        data = None
    if not isinstance(data, dict):
        issue, reason = http_issue(response.status_code, response.headers, response.text)
        return (issue, {}, reason) if issue is not None else unknown
    if any(key in data and data[key] != email for key in ("email", "email_address")):
        return unknown
    # This login endpoint uses HTTP 403 for two distinct credential outcomes.
    # Permit only those whole JSON replies, never an arbitrary 403 or lockout.
    if site == "vivino" and response.status_code == 403 and not response.headers.get("cf-mitigated"):
        messages = {
            "Password is incorrect. Try again or use the link to get an email with log-in information.": Status.FOUND,
            "The supplied email does not exist": Status.NOT_FOUND,
        }
        if set(data) == {"error"} and isinstance(data["error"], str) and data["error"] in messages:
            return messages[data["error"]], {}, None
    accepted = (200, 400) if site == "nba" else (200,)
    issue, reason = http_issue(response.status_code, response.headers, response.text, accepted=accepted)
    if issue is not None:
        return issue, {}, reason
    if site == "nba" and response.status_code == 400:
        if data == {"status": "error", "errorCodes": ["INVALID_PROFILE_STATUS"],
                    "data": {"message": "Profile not found"}}:
            return Status.NOT_FOUND, {}, None
        return unknown
    errors_allowed = {"error_type"} if site == "instagram" else set()
    if has_service_error({k: v for k, v in data.items() if k not in errors_allowed}):
        return unknown
    if site == "wix":
        records = data.get("accountsData")
        if not isinstance(records, list) or not records or type(data.get("emailVerified")) is not bool:
            return unknown
        for record in records:
            if not isinstance(record, dict) or has_service_error(record):
                return unknown
            methods = record.get("userAuthenticatorsData")
            if (not isinstance(record.get("accountId"), str)
                    or not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", record["accountId"])
                    or not isinstance(methods, dict) or has_service_error(methods)
                    or type(methods.get("hasPassword")) is not bool
                    or type(record.get("isBlocked")) is not bool):
                return unknown
        return Status.FOUND, {"email_verified": data["emailVerified"]}, None
    if site == "coursera":
        methods = data.get("loginMethods")
        if methods == ["password"]:
            return Status.FOUND, {"login_methods": methods}, None
        # An empty authentication-method list alone does not prove absence.
        return unknown
    if site == "quizlet":
        responses = data.get("responses")
        if not isinstance(responses, list) or len(responses) != 1 or not isinstance(responses[0], dict):
            return unknown
        outer = responses[0]
        record = outer.get("data")
        if has_service_error(outer) or not isinstance(record, dict) or has_service_error(record):
            return unknown
        item = record.get("validateEmail")
        if (not isinstance(item, dict) or has_service_error(item) or item.get("address") != email
                or item.get("didYouMean") is not None or item.get("isDisposable") is not False):
            return unknown
        if item.get("isValid") is False and item.get("existingAccount") == "magic":
            return Status.FOUND, {"existing_account": "magic"}, None
        if item.get("isValid") is True and "existingAccount" in item and item["existingAccount"] is None:
            return Status.NOT_FOUND, {}, None
    if site == "flipboard":
        if data.get("success") is True and type(data.get("code")) is int and data["code"] == 200:
            if (data.get("valid") is False and type(data.get("errorcode")) is int and data["errorcode"] == 3109
                    and data.get("reason") == "Another account is already associated with this email address"):
                return Status.FOUND, {}, None
            if data.get("valid") is True and data.get("errorcode") is None:
                return Status.NOT_FOUND, {}, None
    if site == "nba":
        record = data.get("data")
        if (data.get("status") == "success" and isinstance(record, dict) and not has_service_error(record)
                and record.get("isFull") is True and not data.get("errorCodes")):
            return Status.FOUND, {}, None
    if site == "instagram":
        if data.get("status") != "ok" or data.get("valid") is not True or data.get("spam") is True:
            return unknown
        if data.get("available") is False and data.get("error_type") == "email_is_taken":
            extra = {}
            if type(data.get("allow_shared_email_registration")) is bool:
                extra["shared_email_registration_allowed"] = data["allow_shared_email_registration"]
            return Status.FOUND, extra, None
        if data.get("available") is True and not data.get("error_type"):
            return Status.NOT_FOUND, {}, None
    return unknown


def result_for(response, site, email, url):
    from ..vendor.user_scanner.core.result import Result

    status, extra, reason = outcome(response, site, email)
    if status is Status.FOUND:
        return Result.taken(url=url, extra=extra)
    if status is Status.NOT_FOUND:
        return Result.available(url=url, extra=extra)
    return Result.error(reason, url=url, extra=extra)
