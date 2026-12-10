"""Internet Archive email field validation; never submit account creation."""
from consensus_osint.core.email_validation import archive_outcome, archive_token
from consensus_osint.core.http import random_user_agent
from consensus_osint.vendor.holehe.core import apply_mailbox_outcome, lookup_result


async def archive(email, client, out):
    name = "archive"
    domain = "archive.org"
    method = "register"
    frequent_rate_limit = False
    result = lookup_result(name, domain, method)
    result["frequent_rate_limit"] = frequent_rate_limit
    out.append(result)
    headers = {"User-Agent": random_user_agent(), "Accept": "application/json",
               "Origin": "https://archive.org", "Referer": "https://archive.org/signup"}
    response = await client.get("https://archive.org/services/csrf-token", headers=headers, follow_redirects=False)
    token, issue = archive_token(response)
    if issue is not None:
        apply_mailbox_outcome(result, issue, http_status=response.status_code)
        return
    response = await client.post("https://archive.org/services/account/signup/",
        json={"field": "username", "value": email, "op": "check", "t": token},
        headers=headers | {"X-CSRF-Token": token}, follow_redirects=False)
    apply_mailbox_outcome(result, archive_outcome(response, email), http_status=response.status_code)
