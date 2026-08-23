import re
from urllib.parse import urlparse


def extract_features(url):
    """
    Extract numerical features from a URL.
    These features are used by the Random Forest model.
    """

    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    # Check whether hostname is an IP address
    is_ip = bool(
        re.match(
            r"^(?:\d{1,3}\.){3}\d{1,3}$",
            hostname
        )
    )

    # Suspicious keywords
    suspicious_keywords = [
        "login",
        "verify",
        "password",
        "account",
        "secure",
        "bank",
        "update",
        "confirm",
        "wallet",
        "payment",
        "credential",
        "suspended",
        "unlock"
    ]

    keyword_count = sum(
        keyword in url.lower()
        for keyword in suspicious_keywords
    )

    # Suspicious redirect parameters
    redirect_keywords = [
        "redirect",
        "url=",
        "next=",
        "return=",
        "continue=",
        "destination="
    ]

    redirect_count = sum(
        keyword in query.lower()
        for keyword in redirect_keywords
    )

    # Number of subdomains
    subdomain_count = max(
        len(hostname.split(".")) - 2,
        0
    )

    features = [
        len(url),
        len(hostname),
        len(path),
        url.count("."),
        url.count("-"),
        url.count("/"),
        url.count("@"),
        url.count("?"),
        url.count("="),
        url.count("&"),
        sum(c.isdigit() for c in url),
        len(re.findall(r"[^a-zA-Z0-9]", url)),
        1 if parsed.scheme == "https" else 0,
        1 if is_ip else 0,
        keyword_count,
        redirect_count,
        subdomain_count
    ]

    return features