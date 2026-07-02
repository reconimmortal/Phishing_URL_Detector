def detect_phishing(url):
    score = 0

    # Rule 1: URL length
    if len(url) > 75:
        score += 1

    # Rule 2: Uses HTTP instead of HTTPS
    if url.startswith("http://"):
        score += 2

    # Rule 3: @ symbol
    if "@" in url:
        score += 2

    # Rule 4: Too many hyphens
    if url.count("-") >= 2:
        score += 1

    # Rule 5: Too many dots
    if url.count(".") > 3:
        score += 1

    # Rule 6: IP Address instead of domain
    parts = url.replace("http://", "").replace("https://", "").split("/")[0]
    nums = parts.split(".")
    if len(nums) == 4:
        ip = True
        for n in nums:
            if not n.isdigit():
                ip = False
        if ip:
            score += 3

    # Rule 7: Suspicious keywords
    keywords = [
        "login",
        "verify",
        "secure",
        "update",
        "bank",
        "account",
        "paypal",
        "amazon",
        "password",
        "confirm"
    ]

    for word in keywords:
        if word in url.lower():
            score += 1

    # Final decision
    if score >= 4:
        return "PHISHING URL"

    return "SAFE URL"