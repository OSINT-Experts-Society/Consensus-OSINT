from consensus_osint.core.provider_contracts import email_flag_outcome
from consensus_osint.vendor.holehe.core import apply_mailbox_outcome, lookup_result


async def replit(email, client, out):
    name = "replit"
    domain = "replit.com"
    method = "register"
    frequent_rate_limit = True
    result = lookup_result(name, domain, method)
    result["frequent_rate_limit"] = frequent_rate_limit
    out.append(result)
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 6.1; WOW64; rv:40.0) Gecko/20100101 Firefox/40.1",
        "Accept": "application/json", "Connection": "keep-alive",
        "Accept-Language": "fr,fr-FR;q=0.8,en-US;q=0.5,en;q=0.3",
        "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest",
        "Origin": "https://replit.com",
    }
    response = await client.post("https://replit.com/data/user/exists", headers=headers,
                                 json={"email": email}, follow_redirects=False)
    apply_mailbox_outcome(result, email_flag_outcome(response, "exists", email),
                         http_status=response.status_code)
