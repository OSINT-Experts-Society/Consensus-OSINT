import httpx

from consensus_osint.core.email_parity_contracts import result_for
from consensus_osint.vendor.user_scanner.core.result import Result


async def _check(email: str) -> Result:
    show_url = "https://coursera.org"
    url = "https://www.coursera.org/api/userAccounts.v1"

    params = {
        'action': "getLoginMethods",
        'email': email
    }

    headers = {
        'User-Agent': "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Mobile Safari/537.36",
        'Accept': "application/json",
        'X-Requested-With': "XMLHttpRequest",
        'X-Coursera-Application': "front-page",
        'Origin': "https://www.coursera.org",
        'Referer': "https://www.coursera.org/?authMode=signup"
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(url, params=params, json={}, headers=headers)
            return result_for(response, "coursera", email, show_url)

    except httpx.ConnectTimeout:
        return Result.error("Connection timed out (Coursera)")
    except httpx.ReadTimeout:
        return Result.error("Server took too long to respond (Coursera)")
    except Exception as e:
        return Result.error(e)


async def validate_coursera(email: str) -> Result:
    return await _check(email)
