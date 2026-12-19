scoreTypesAbuseIPDB = [
    (80,"CRITICAL"),
    (50,"HIGH"),
    (20,"MEDIUM"),
]

scoreTypesVt = [
    (5, "CRITICAL"),
    (2, "HIGH"),
    (1,"MEDIUM"),
]

def getVerdict(score: int, searchLocation: list):
    for minScore, resultType in searchLocation: # we will be getting the type based on the score we get
        if  score>= minScore:
            return resultType

    return "LOW"

def getScoreAbuseIPDB(abuseResult: dict): # getting results from AbuseIPDB
    if "error" in abuseResult: # error has happened
        return {
            "score": 0,
            "verdict": "UNKNOWN",
            "reason": abuseResult["error"]
        }

    score = abuseResult["score"]
    reports = abuseResult["reports"]
    verdict = getVerdict(score,  scoreTypesAbuseIPDB)
    reason = f"AbuseIPDB score is {score}% based on its {reports} reports"

    return { # return infromation from the result
        "score": score,
        "verdict": verdict,
        "reason": reason
    }

def getVtScore(vtResult: dict):
    if "error" in vtResult: # error has happened
        return {
            "score": 0,
            "verdict": "UNKNOWN",
            "reason": vtResult["error"]
        }
    # get results of virustotal
    malicious = vtResult["malicious"]
    suspicious = vtResult["suspicious"]
    total = vtResult["totalEngines"]
    verdict = getVerdict(malicious, scoreTypesVt)

    # we should count suspicious ones too
    if malicious == 0 and suspicious >= 2:
        verdict = "MEDIUM"

    # get score as a percent
    score = int((malicious / total) * 100) if total > 0 else 0

    return {
        "score": score,
        "verdict": verdict,
        "reason": f"{malicious} malicious and {suspicious} suspicious out of {total} engines"
    }
