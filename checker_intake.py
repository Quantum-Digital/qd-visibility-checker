"""Server-side intake for the public Website Visibility Checker."""
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

SALUTATIONS = ("Mr", "Ms", "Mrs", "Dr", "Prof", "Assoc Prof", "Miss", "Mx", "Other")
CAMPAIGN_KEYS = ("utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content")
FORM_TITLE = "Website Visibility Assessment Request"


def contact_payload(data, website, now=None):
    """Validate the required details and construct the existing QD intake envelope."""
    def name(key, label):
        value = data.get(key)
        if not isinstance(value, str):
            raise ValueError(f"Enter your {label}.")
        value = value.strip()
        if not value or len(value) > 80 or not any(c.isalpha() for c in value) or any(
            not (c.isalpha() or c in " '-.’") for c in value
        ):
            raise ValueError(f"Enter a valid {label}.")
        return value

    salutation = data.get("salutation")
    if salutation not in SALUTATIONS:
        raise ValueError("Select your salutation.")
    first = name("first_name", "first name")
    last = name("last_name", "last name")
    email = data.get("email")
    if not isinstance(email, str):
        raise ValueError("Enter your email address.")
    email = email.strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+", email):
        raise ValueError("Enter a valid email address.")
    phone = data.get("mobile")
    if not isinstance(phone, str) or len(phone) > 32:
        raise ValueError("Enter your mobile number.")
    phone = re.sub(r"[\s().-]", "", phone.strip())
    if re.fullmatch(r"04[0-9]{8}", phone):
        phone = "+61" + phone[1:]
    elif re.fullmatch(r"614[0-9]{8}", phone):
        phone = "+" + phone
    if not re.fullmatch(r"\+[1-9][0-9]{7,14}", phone) or (phone.startswith("+61") and not re.fullmatch(r"\+614[0-9]{8}", phone)):
        raise ValueError("Enter an Australian mobile number (04...) or an international mobile number with its country code.")
    submitted = data.get("submitted_at")
    try:
        if not isinstance(submitted, str) or len(submitted) > 40:
            raise ValueError
        stamp = datetime.fromisoformat(submitted.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError
        stamp = stamp.astimezone(timezone.utc)
        elapsed = ((now or datetime.now(timezone.utc)) - stamp).total_seconds()
        if not -600 <= elapsed <= 86400:
            raise ValueError
    except (ValueError, OverflowError):
        raise ValueError("Refresh the page and submit your details again.") from None
    safe_site = urlsplit(website)._replace(query="", fragment="").geturl()
    result = {
        "Form Title": FORM_TITLE,
        "Submission Date": stamp.isoformat(timespec="milliseconds"),
        "Title (Dr, Ms, Mr, Prof)": salutation,
        "First Name": first,
        "Last Name": last,
        "Email": email,
        "Mobile Number": phone,
        "Website": safe_site,
        "Message": "Automated Website Visibility Checker assessment requested.",
        "qd_capture_route": "website_visibility_checker",
    }
    attribution = data.get("attribution")
    if isinstance(attribution, dict):
        for key in CAMPAIGN_KEYS:
            value = attribution.get("qd_" + key, "")
            if isinstance(value, str):
                value = value.strip()
                if (0 < len(value) <= 120 and re.fullmatch(r"[a-zA-Z0-9_. +~-]+", value)
                        and not re.search(r"\b(?:https?|www)\b|\b[0-9]{7,}\b", value, re.I)):
                    result["qd_" + key] = value
        host = attribution.get("qd_referrer_host", "")
        if isinstance(host, str):
            host = host.strip().lower()
            if (0 < len(host) <= 120 and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host)
                    and not re.search(r"(^|\.)quantumdigital\.com\.au$", host)
                    and host != "qd-visibility-checker.onrender.com"):
                result["qd_referrer_host"] = host
        if attribution.get("qd_gclid") == "present":
            result["qd_gclid"] = "present"
    return result


def deliver(payload, post):
    """Accept only the configured, server-side Make endpoint. Never expose its URL."""
    url = os.getenv("QD_CHECKER_INTAKE_WEBHOOK_URL", "")
    try:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or parsed.netloc != "hook.us2.make.com"
                or not re.fullmatch(r"/[A-Za-z0-9]+", parsed.path)
                or parsed.query or parsed.fragment):
            return False
        response = post(url, json=payload, timeout=(5, 15), allow_redirects=False)
        return 200 <= response.status_code < 300
    except Exception:
        return False
