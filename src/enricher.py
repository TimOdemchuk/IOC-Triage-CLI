import json
import os
import time
import requests
import base64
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
    os.makedirs(os.path.dirname(cacheFile), exist_ok=True)
    with open(cacheFile, "w") as file:
        json.dump(cache, file, indent=2) # save json to the cache

def checkVirusTotal(ioc: str, iocType: str, useCache: bool = True):
    # caching so we don't have to send requests multiple times on the api key
    cache = loadCache()
    cacheKey = f"vt:{iocType}:{ioc}"

    if useCache:

        if cacheKey in cache: 
            entry = cache[cacheKey]
            age = time.time() - entry["savedAt"]

            if age < cacheTtlSeconds:
                return entry["data"]

    apiKey = os.getenv("VIRUSTOTAL_API_KEY")

    if not apiKey:
        return {"error": "Missing VIRUSTOTAL api Key"}

    headers = {"x-apikey": apiKey}

    # get type of ioc
    if iocType == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    elif iocType == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    elif iocType == "url":
        urlId = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{urlId}"
    else:
        return {"error": f"Unsupported IOC type for VirusTotal: {iocType}"}

    response = requests.get(url, headers=headers, timeout=15)

    # get response of virustotal
    if response.status_code == 404:
        return {"error": "not found in VirusTotal database"}

    if response.status_code != 200:
        return {"error": f"VirusTotal API error: {response.status_code}"}

    # here we will split it all apart so we can put it into a json
    stats = response.json()["data"]["attributes"]["last_analysis_stats"]
    malicious = stats.get("malicious",0)
    suspicious = stats.get('suspicious',0)
    total = sum(stats.values())

    result = {
        "source": "VirusTotal",
        "malicious": malicious,
        "suspicious": suspicious,
        "totalEngines": total
    }

    # cache the results first for later using
    cache[cacheKey] = {
        "savedAt": time.time(),
        "data": result
    }

    saveCache(cache)

    return result
def checkAbuseIpdb(ip: str, useCache: bool = True):
    # caching so we don't have to send requests multiple times on the api key
    cache = loadCache()

    if useCache:
        if ip in cache:
            entryIp = cache[ip]
            age = time.time() - entryIp["savedAt"] # check time between when was last scan

            if age < cacheTtlSeconds:
                return entryIp["data"]

    apiKey = os.getenv("ABUSEIPDB_API_KEY") # Get the api key

    if not apiKey:
        return {"error": "Missing ABUSEIPDB API key in .env"} # Missing api key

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