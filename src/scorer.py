scoreTypes = [
    (80,"CRITICAL"),
    (50,"HIGH"),
    (20,"MEDIUM"),
    (0,"LOW"),
]

def getVerdict(score: dict):
    for minScore, resultType in scoreTypes: # we will be getting the type based on the score we get
        if  score>= minScore:
            return resultType

    return "LOW"

def getScore(abuseResult: dict): # getting results from AbuseIPDB
    if "error" in abuseResult: # error has happened
        return {
            "score": 0,
            "verdict": "UNKNOWN",
            "reason": abuseResult["error"]
        }

    score = abuseResult["score"]
    reports = abuseResult["reports"]
    verdict = getVerdict(score)
    reason = f"AbuseIPDB score is {score}% based on its {reports} reports"

    return { # return infromation from the result
        "score": score,
        "verdict": verdict,
        "reason": reason
    }