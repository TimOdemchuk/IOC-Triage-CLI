import ipaddress

def defang(url: str): # seperate url
    url = url.replace("http://","hxxp://")
    url = url.replace("https://","hxxps://")
    url = url.replace(".","[.]")

    return url

def detect_type(value: str): # detect type of string
    value = value.strip()

    if value.startswith("http://") or value.startswith("https://"): # detect urls
        return "url"
    elif len(value) == 64: # detect sha256
        hexCharacters = "0123456789abcdefABCDEF"
        isHex = True

        for character in value:
            if character not in hexCharacters:
                isHex = False
                break
        if isHex:
            return "sha256"


    try: # detect ips
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass

    if "." in value and " " not in value: # detect domain
        return "domain"
    return "unknown"
