from urllib.parse import quote

from consensus_osint.core.models import Status
from consensus_osint.core.profile_metadata_rules import outcome
from consensus_osint.vendor.user_scanner.core.helpers import get_random_user_agent
from consensus_osint.vendor.user_scanner.core.orchestrator import Result, make_request

def validate_ok(user: str) -> Result:
    encoded_user = quote(user, safe="")
    url = f"https://ok.ru/{encoded_user}"
    
    headers = {
        "User-Agent": get_random_user_agent(),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9",
        "Accept-Language": "en-US,en;q=0.9",
    }
    
    try:
        response = make_request(url, headers=headers, follow_redirects=False)
        status, fields, reason = outcome("ok", response.status_code, response.text, user, response.headers)
        if status is Status.NOT_FOUND:
            return Result.available(url=url)
        if status is Status.FOUND:
            return Result.taken(extra=fields, url=url)
        return Result.error(reason, url=url)
        
    except Exception as e:
        return Result.error(e, url=url)
