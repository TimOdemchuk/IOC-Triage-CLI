import json
import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()

cacheFile = "data/cache.json"
cacheTtlSeconds = 86400 # 24 hours

def loadCache(): # load cache
    if not os.path.exists(cacheFile): # cache already exists
        return {}

    try:
        with open(cacheFile,"r") as file: # read file
            return json.load(file)
    except (json.JSONDecodeError,OSError):
        return {}

def saveCache(cache: dict):
    with open(cacheFile,"w") as file:
        return json.dump(cache, file, indent=4) # save json to the cache

def checkAbuseIpdb(ip: str):
    # caching so we don't have to send requests multiple times on the api key
    cache = loadCache()

    if ip in cache:
        entryIp = cache[ip]
        age = time.time() - entryIp["savedAt"] # check time between when was last scan

        if age < cacheTtlSeconds:
            return entryIp["data"]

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

    # save results to cache for later use
    result = {
        "source": "AbuseIPDB",
        "score": data["abuseConfidenceScore"],
        "reports": data["totalReports"],
        "country": data["countryCode"],
        "isp": data["isp"]
    }

    cache[ip] = {
        "savedAt": time.time(),
        "data": result
    }

    saveCache(cache)

    return { # return data
        "source": "AbuseIPDB",
        "score": data["abuseConfidenceScore"],
        "reports": data["totalReports"],
        "country": data["countryCode"],
        "isp": data["isp"]
    }