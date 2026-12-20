import ipaddress

punctuation = "\"',()[]<>="
ignoreExtentions = (".log", ".txt", ".json", ".xml", ".csv", ".py", ".js", ".ts", ".html", ".css", ".exe", ".dll", ".zip", ".tar", ".gz", ".png", ".jpg")

def refang(text):
    replacements = [ # we will be undoing the defanging so we can look up real IOC
        ("hxxps[:]//", "https://"),
        ("hxxp[:]//", "http://"),
        ("hxxps://", "https://"),
        ("hxxp://", "http://"),
        ("[.]", "."),
        ("(.)", "."),
        ("[:]", ":"),
        ("[@]", "@"),
    ]

    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#")) # drop comment lines
    for bad, good in replacements:
        text = text.replace(bad,good)
    return text

def isPrivIp(ip):
    try:
        return not ipaddress.IPv4Address(ip).is_global # skip lan/private ips since those are pointless to go through
    except ValueError:
        return True

def isDomain(word):
    lower = word.lower()

    if lower.endswith(ignoreExtentions): # skip log file names etc
        return False

    parts = lower.split(".")

    if len(parts) < 2: #needs name + tld
        return False
    if any(part == "" for part in parts): # we will ignore things like site..com
        return False
    return parts[-1].isalpha() # keep simple tld check

def extractIocs(text):
    text = refang(text)
    found = []

    for word in text.split():
        word = word.strip(punctuation) # gettting rid of outer punctuation
        if "=" in word and not word.startswith("http"):
            word = word.split("=", 1)[1].strip(punctuation)# get value from src=1.2.3.4
        if word.startswith(("http://", "https://")): # urls
            if word not in found:
                found.append(word) 
        elif len(word) == 64: # hashes
            hexCharacters = "0123456789abcdefABCDEF"
            isHex = True

            for character in word:
                if character not in hexCharacters:
                    isHex = False
                    break
            if isHex:
                hashed = word.lower()
                if hashed not in found:
                    found.append(word.lower()) # hash
        elif not isPrivIp(word): # priv ips
            if word not in found:
                found.append(word)
        elif isDomain(word): # domains
           domain = word.lower()
           if domain not in found:
               found.append(domain)
               
    return found