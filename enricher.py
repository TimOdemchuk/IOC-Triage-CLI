import os
import requests
from dotenv import load_dotenv

load_dotenv()

def checkAbuseIpdb(ip: str):
    apiKey = os.getenv("ABUSEIPDB_API_KEY") # Get the api key

    if not apiKey:
        return {"error": "Missing API key in .env"} # Missing api key

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": apiKey,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": "90",
    }

    try: # getting the response and checking status codes
        response = requests.get(url, headers=headers, params=params, timeout=10)
    except requests.RequestException: # network error
        return {"error": "Network error contacting AbuseIPDB"}

    if response.status_code == 401: # invalid api key
        return {"error": "API key is invalid"}
    elif response.status_code == 429: # ratelimit
        return {"error": "You are being ratelimited by AbuseIPDB"}
    elif response.status_code != 200: # normal
        return {"error": f"AbuseIPDB returned status {response.status_code}"}

    data = response.json()["data"]

    return { # return data
        "source": "AbuseIPDB",
        "score": data["abuseConfidenceScore"],
        "reports": data["totalReports"],
        "country": data["countryCode"],
        "isp": data["isp"]
    }