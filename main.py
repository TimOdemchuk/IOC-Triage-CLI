from src.reporter import defang, detectType
from src.enricher import checkAbuseIpdb, checkVirusTotal
from src.scorer import getScoreAbuseIPDB, getVtScore
from src.extractor import extractIocs
import argparse
import csv
import sys

reset = "\033[0m"
colors = {
    "CRITICAL": "\033[91m", # red
    "HIGH": "\033[93m", # yellow
    "MEDIUM": "\033[96m", # cyan
    "LOW": "\033[92m", # green
    "UNKNOWN": "\033[90m", # gray
}

def getExtractText(source):
    if source == "-":
        return sys.stdin.read()
    with open(source,"r", encoding="utf-8", errors="replace") as file:
        return file.read()
    
def getColorVerdict(verdict: str): # colors for the output
    color = colors.get(verdict,"")
    return f"{color}{verdict}{reset}"

def runLookup(ioc: str, useCache: bool = True): # run the entire loo kup
    typeIoc = detectType(ioc)
    safeIoc = defang(ioc)

    if typeIoc == "ip": # for ips
        source = "AbuseIPDB"
        raw = checkAbuseIpdb(ioc, useCache=useCache)
        result = getScoreAbuseIPDB(raw)
    elif typeIoc in ("domain","url","hash"): # for domains, urls and hashes
        source = "VirusTotal"
        raw = checkVirusTotal(ioc, typeIoc,useCache=useCache)
        result = getVtScore(raw)
    else:
        return None

    return  {
        "ioc": safeIoc,
        "type": typeIoc,
        "source": source,
        "verdict": result["verdict"],
        "score": result["score"],
        "reason": result["reason"]
    }

def triageExtracted(filePath: str, exportPath: str = "data/report.csv", useCache: bool = True):
    iocs = extractIocs(getExtractText(filePath)) # get unique iocs
    results = []

    if not iocs:
        print("No IOCs found")
        return

    for ioc in iocs:
        data = runLookup(ioc, useCache=useCache) # check for cache and score the ioc

        if data:
            data["event"] = f"extracted from {filePath}" # then we tag where ioc came from
            results.append(data)

    results.sort(key=lambda item: item["score"], reverse=True) # highest risk first (sorted)

    for item in results:
        print(f"[{getColorVerdict(item['verdict'])}] {item['ioc']} ({item['score']}/100) [{item['source']}] - {item['event']}")

    if exportPath and results:
        with open(exportPath,"w", newline="") as outFile: # save sorted csv report
            writer = csv.DictWriter(outFile, fieldnames=["verdict", "score", "ioc", "type", "source", "event", "reason"])
            writer.writeheader()
            writer.writerows(results)

def triage(ioc: str, useCache: bool = True):
    data = runLookup(ioc, useCache=useCache)

    if not data:
        print(f"Unsupported type: {defang(ioc)}\n")
        return
    
    verdictText = getColorVerdict(data["verdict"])
    print(f"\nIOC:       {data['ioc']} ({data['type']})")
    print(f"Source:     {data['source']}")
    print(f"Verdict:    {verdictText} ({data['score']}/100)")
    print(f"Reason:     {data['reason']}\n")

def triageCsv(filePath: str, exportPath: str = "data/report.csv", useCache: bool = True): # open csv 
    results = []

    with open(filePath,"r") as file:
        reader = csv.DictReader(file)

        for row in reader: # get results of samples
            ioc = row.get("src_ip","").strip()
            event = row.get("event","").strip()

            if not ioc:
                continue

            data = runLookup(ioc, useCache=useCache)

            if not data:
                continue

            data["event"] = event
            results.append(data)

    # make highest risk be first 
    results.sort(key=lambda item: item["score"], reverse=True)

    print()
    for item in results:
        colorVerdict = getColorVerdict(item["verdict"])
        print(f"[{colorVerdict}] {item['ioc']} ({item['score']}/100) [{item['source']}] - {item['event']}")

    # export sorted report to csv

    if exportPath and results:
        with open(exportPath, "w", newline="") as outFile:
            fieldnames = ["verdict", "score", "ioc", "type", "source", "event", "reason"]
            writer = csv.DictWriter(outFile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)
        print(f"\nSaved report to {exportPath}\n")

def interactiveMode(useCache: bool = True):
    while True:
        target = input("Enter an IP, Domain, URL, Hash or 'csv' for batch mode (q to quit): ").strip()

        if target.lower() == "q":
            break
        elif target.lower() == "csv":
            triageCsv("data/sample_alerts.csv", useCache=useCache)
            print()
            continue
        elif target == "":
            continue

        triage(target, useCache=useCache)

def main():
    parser = argparse.ArgumentParser(description="IOC Triage CLI tool using AbuseIPDB and VirusTotal")
    parser.add_argument("ioc", nargs="?", help="IP, domain, URL or SHA256 hash to check")
    parser.add_argument("--csv", dest="csvFile", help="Path to CSV file for batch mode")
    parser.add_argument("--out", dest="outFile", default="data/report.csv", help="Output path for batch CSV report")
    parser.add_argument("--no-cache", action="store_true", help="Bypass 24 hour cache")
    parser.add_argument("--extract", dest="extractFile", help="Extracts domains, ips, and hashes from files")

    args = parser.parse_args()
    useCache = not args.no_cache

    if args.csvFile:
        triageCsv(args.csvFile, args.outFile, useCache=useCache)
    elif args.extractFile:
        triageExtracted(args.extractFile, args.outFile, useCache=useCache)
    elif args.ioc:
        triage(args.ioc, useCache=useCache)
    else:
        interactiveMode(useCache=useCache)

if __name__ == "__main__":
    main()