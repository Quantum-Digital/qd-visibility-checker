"""Prepare a bounded, readable CRM copy of the completed public assessment."""
import math
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

PRIORITIES = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)


def safe_url(raw):
    try:
        p = urlsplit(str(raw))
        if p.scheme not in ("http", "https") or not p.hostname:
            return ""
        host = p.hostname
        return p._replace(netloc=host, query="", fragment="").geturl()
    except (ValueError, TypeError):
        return ""


def text(value, limit=1000):
    """Remove unseen personal identifiers from URL queries, and control characters."""
    value = str(value or "")
    value = URL_RE.sub(lambda m: safe_url(m.group(0)), value)
    value = "".join(c if c in "\n\t" or ord(c) >= 32 else " " for c in value)
    return value[:limit].strip()


def result_payload(intake, assessment, now=None):
    findings = assessment.get("findings", [])
    verified = [f for f in findings if f.get("status") in ("Pass", "Review")]
    if not verified:
        raise ValueError("No verified checks")
    passed = sum(f.get("status") == "Pass" for f in verified)
    score = math.floor(100 * passed / len(verified) + 0.5)
    issues = [f for f in verified if f.get("status") == "Review"]
    priorities = sorted(issues, key=lambda f: PRIORITIES.get(f.get("priority"), 4))[:5]
    summary = "\n".join(f"{i}. [{text(f.get('priority'), 30)}] {text(f.get('name'), 150)} — {text(f.get('recommendation'), 400)}" for i, f in enumerate(priorities, 1))
    if not summary:
        summary = "No issues among the verified checks; further review may still be useful."

    stamp = datetime.fromisoformat(intake["Submission Date"])
    completed = (now or datetime.now(timezone.utc)).astimezone(ZoneInfo("Australia/Sydney"))
    site = safe_url(assessment.get("url")) or safe_url(intake.get("Website"))
    host = re.sub(r"[^a-zA-Z0-9.-]", "-", urlsplit(site).hostname or "website")[:95] or "website"
    reference = stamp.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    filename = f"QD-SEO-assessment-{host}-{reference}.txt"
    lines = [
        "QUANTUM DIGITAL — WEBSITE SEO VISIBILITY ASSESSMENT",
        f"Website: {site}",
        f"Completed: {completed:%d %b %Y %H:%M %Z}",
        f"Verified checks passed: {score}% ({passed}/{len(verified)})",
        f"Items to review: {len(issues)}; not verified: {len(findings)-len(verified)}",
        f"Pages sampled: {len(assessment.get('pages', []))}",
        "Score is an unweighted pass rate among verified checks, not an actual Google ranking, sales lead score or guarantee.",
        text(assessment.get("scope"), 700),
        "",
        "PRIORITY ACTION PLAN",
        summary,
        "",
        "ALL CHECKS",
    ]
    # Preserve all findings; limit untrusted evidence and recommendations individually.
    for f in findings:
        lines.extend([f"{text(f.get('category'),80)} | {text(f.get('name'),120)} — {text(f.get('status'),40)}"
                      + (f" ({text(f.get('priority'),30)})" if f.get("status") == "Review" else ""),
                      f"Evidence: {text(f.get('evidence'),650)}",
                      f"Recommended action: {text(f.get('recommendation'),350)}", ""])
    lines.append("PAGES AND NAVIGATION COVERAGE")
    for p in assessment.get("coverage", []):
        lines.append(f"{text(p.get('label'),100)} | {safe_url(p.get('url'))} | {text(p.get('status'),60)} | HTTP {text(p.get('http_status'),10)}")
    lines.append("")
    lines.append("PAGESPEED LAB RESULTS (where available)")
    perf = assessment.get("performance_details") or {}
    for device in ("desktop", "mobile"):
        p = perf.get(device)
        if not isinstance(p, dict):
            lines.append(f"{device.title()}: unavailable")
            continue
        lines.append(f"{device.title()}: performance {p.get('score')}/100; accessibility {p.get('accessibility')}/100; best practices {p.get('best_practices')}/100; SEO {p.get('seo')}/100")
        lines.append(f"LCP {p.get('lcp')} ms; CLS {p.get('cls')}; TBT {p.get('tbt')} ms; FCP {p.get('fcp')} ms")
        for opp in p.get("opportunities", [])[:10]:
            lines.append(f"- {text(opp.get('title'),160)}: {text(opp.get('detail'),120)}")
    lines.extend(["", "LIMITATIONS", "Static HTML sampling, incomplete JavaScript-only navigation and optional Lighthouse lab measurements. Search Console data, Google rankings, backlinks, clinical accuracy and advertising compliance are not verified by this public assessment."])
    report = "\n".join(lines)
    if len(report) > 35000:
        report = report[:34500] + "\n[Further detail available in the visitor's downloadable report.]\n"
    return {
        "event": "qd_checker_assessment_completed",
        "email": intake["Email"],
        "submission_date": intake["Submission Date"],
        "completed_date": completed.date().isoformat(),
        "score": score,
        "filename": filename,
        "report_text": report,
        "priority_summary": summary,
    }


def deliver(payload, post, pause=time.sleep):
    """Only acknowledge a confirmed CRM save, not a generic webhook acceptance."""
    url = os.getenv("QD_CHECKER_RESULT_WEBHOOK_URL", "")
    try:
        p = urlsplit(url)
        if (p.scheme != "https" or p.netloc != "hook.us2.make.com"
                or not re.fullmatch(r"/[A-Za-z0-9]+", p.path) or p.query or p.fragment):
            return False
        # A 409 explicitly means the lead could not yet be matched. Briefly retry;
        # do not automatically repeat after a timeout where a write may be in progress.
        for attempt in range(2):
            response = post(url, json=payload, timeout=(3, 12), allow_redirects=False)
            if response.status_code == 200 and response.text.strip() in ("saved", "already_saved"):
                return True
            if response.status_code != 409 or attempt:
                return False
            pause(2)
        return False
    except Exception:
        return False
