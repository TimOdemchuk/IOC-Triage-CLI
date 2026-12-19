from src.reporter import defang, detectType
from src.enricher import checkAbuseIpdb
from src.scorer import getScore
import csv

def triage(ioc: str):
    typeIoc = detectType(ioc)
    safeIoc = defang(ioc)

    print(f"IOC: {safeIoc} ({typeIoc})")

    if typeIoc != "ip":
        print("Skipping abuseIPDB (IPs only supported)")
        return

    abuseResult = checkAbuseIpdb(ioc)
    result = getScore(abuseResult)

    print(f"Verdict: {result['verdict']} ({result['score']}/100)")
    print(f"Reason: {result['reason']}")

def triageCsv(filePath: str): # open csv (sample)
    results = []

    with open(filePath,"r") as file:
        reader = csv.DictReader(file)

        for row in reader: # get results of samples
            ip = row["src_ip"].strip()
            event = row["event"]
            abuseResult = checkAbuseIpdb(ip)
            scoreData = getScore(abuseResult)

            results.append({
                "ioc": defang(ip),
                "event": event,
                "score": scoreData["score"],
                "verdict": scoreData["verdict"],
                "reason": scoreData["reason"]
            })
    # make highest risk be first 
    results.sort(key=lambda item: item["score"], reverse=True)

    for item in results:
        print(f"[{item['verdict']}] {item['ioc']} ({item['score']}/100) - {item['event']}")

while True:
    target = input("Enter an IP, Domain, URL, Hash or 'csv' for batch mode (q to quit): ")

    if target.lower() == "q":
        break
    elif target == "csv":
        triageCsv("data/sample_alerts.csv")
        print()
        continue
    elif target == "":
        continue

    triage(target)