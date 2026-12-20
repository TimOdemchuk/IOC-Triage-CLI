from unittest.mock import patch, MagicMock
from main import detectType, defang
from src.scorer import getScoreAbuseIPDB, getVtScore
from src.enricher import checkAbuseIpdb
from src.extractor import extractIocs

def testDetectType():
    assert detectType("8.8.8.8") == "ip"
    assert detectType("google.com") == "domain"
    assert detectType("https://google.com") == "url"
    assert detectType("a" * 64) == "sha256"

def testDefang():
    assert defang("8.8.8.8") == "8[.]8[.]8[.]8"
    assert defang("https://google.com") == "hxxps://google[.]com"

def testScoring():
    assert getScoreAbuseIPDB({"score": 19, "reports": 1})["verdict"] == "LOW"
    assert getScoreAbuseIPDB({"score": 80, "reports": 10})["verdict"] == "CRITICAL"

    assert getVtScore({"malicious": 0, "suspicious": 0, "totalEngines": 90})["verdict"] == "LOW"
    assert getVtScore({"malicious": 5, "suspicious": 0, "totalEngines": 90})["verdict"] == "CRITICAL"

@patch("src.enricher.loadCache", return_value={})
@patch("src.enricher.saveCache")
@patch("src.enricher.requests.get")

def testRateLimit(mockGet, mockSave, mockLoad):
    mockGet.return_value = MagicMock(status_code=429)

    result = checkAbuseIpdb("8.8.8.8", useCache=False)

    assert result is None or "error" in result

def testScoringError():
    assert getScoreAbuseIPDB({"error": "timeout"})["verdict"] == "UNKNOWN"
    assert getVtScore({"error": "rate limit"})["verdict"] == "UNKNOWN"

def testExtractIocsLogLine():
    logLine = 'SRC=192.168.1.5 DST=185.220.101.4 url=hxxp[:]//bad[.]example/a.exe", file=app.log'
    result = extractIocs(logLine)

    assert "185.220.101.4" in result
    assert "http://bad.example/a.exe" in result
    assert "192.168.1.5" not in result
    assert "app.log" not in result