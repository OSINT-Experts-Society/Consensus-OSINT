import httpx

from consensus_osint.core.email_parity_contracts import result_for
from consensus_osint.vendor.user_scanner.core.result import Result


async def _check(email: str) -> Result:
    url = "https://api.quizlet.com/3.11/validate-email"
    show_url = "https://quizlet.com"

    params = {
        "client_id": "XbSGGchEnA",
    }

    payload = {
        "email": email,
    }

    headers = {
        "User-Agent": "QuizletAndroid/10.47 Dalvik/2.1.0 (Linux; U; Android 13; Pixel 6 Build/TQ3A.230901.001)",
        "Accept-Encoding": "gzip",
        "accept-language": "en-US",
        "content-type": "application/json; charset=UTF-8",
    }

    async with httpx.AsyncClient() as client:
        try:
            response = await client.post(url, params=params, json=payload, headers=headers, timeout=6.0)
            return result_for(response, "quizlet", email, show_url)

        except Exception as e:
            return Result.error(e, url=show_url)


async def validate_quizlet(email: str) -> Result:
    """
    Quizlet learning app email validator.
    Checks validate-email endpoint and returns verdict based on isValid.
    """
    return await _check(email)
