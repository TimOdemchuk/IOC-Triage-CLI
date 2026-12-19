from unittest.mock import patch, MagicMock
from main import detectType, defang
from src.scorer import getScoreAbuseIPDB, getVtScore
from src.enricher import checkAbuseIpdb

def test_detectType():
    assert detectType("8.8.8.8") == "ip"
    assert detectType("google.com") == "domain"
    assert detectType("https://google.com") == "url"
    assert detectType("a" *64) == "sha256"

def test_defang():
    assert defang("8.8.8.8") == "8[.]8[.]8[.]8"
    assert defang("https://google.com") == "hxxps://google[.]com"


def test_scoring():
    assert getScoreAbuseIPDB({"score": 19, "reports": 1})["verdict"] == "LOW"
    assert getScoreAbuseIPDB({"score": 80, "reports": 10})["verdict"] == "CRITICAL"
    
    assert getVtScore({"malicious": 0, "suspicious": 0, "totalEngines": 90})["verdict"] == "LOW"
    assert getVtScore({"malicious": 5, "suspicious": 0, "totalEngines": 90})["verdict"] == "CRITICAL"


@patch("src.enricher.loadCache", return_value={})
@patch("src.enricher.saveCache")
@patch("src.enricher.requests.get")

def test_rateLimit(mockGet, mockSave, mockLoad):
    mockGet.return_value = MagicMock(status_code=429)

    result = checkAbuseIpdb("8.8.8.8", useCache=False)

    assert result is None or "error" in result

def test_scoringError():
    assert getScoreAbuseIPDB({"error": "timeout"})["verdict"] == "UNKNOWN"
    assert getVtScore({"error": "rate limit"})["verdict"] == "UNKNOWN"