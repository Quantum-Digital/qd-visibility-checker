import json
from pathlib import Path
from playwright.sync_api import sync_playwright

HOST="https://audit.quantumdigital.com.au"
SITE="https://www.quantumdigital.com.au"
def check(name, condition):
    if not condition:
        raise AssertionError(name)
    print("PASS: "+name,flush=True)

with sync_playwright() as p:
    browser=p.chromium.launch()
    ctx=browser.new_context(accept_downloads=True,viewport={"width":1440,"height":1000})
    page=ctx.new_page()
    errors=[]
    page.on("pageerror",lambda e:errors.append(str(e)))
    response=page.goto(HOST+"/tracker",wait_until="domcontentloaded",timeout=90000)
    check("Tracker loads over HTTPS",response and response.ok)
    check("Tracker heading visible",page.get_by_role("heading",name="Website Improvement Tracker",exact=True).is_visible())
    page.locator("#client").fill("Quantum Digital – acceptance test")
    page.locator("#site").fill(SITE)
    page.get_by_role("button",name="Create project").click()
    check("Project created",page.locator("#actions").is_visible())
    with page.expect_response(lambda r:r.url.endswith("/api/audit") and r.request.method=="POST",timeout=150000) as pending:
        page.locator("#baseline").click()
    baseline=pending.value.json()
    check("Baseline API succeeded",pending.value.ok)
    page.wait_for_function("document.querySelector('#status').textContent.includes('Baseline saved')",timeout=15000)
    check("Baseline pages returned",len(baseline.get("coverage",[]))>0)
    print("Baseline coverage:",len(baseline["coverage"]),flush=True)
    print("Baseline mobile/desktop scores:",[(k,(v or {}).get("score")) for k,v in baseline.get("performance_details",{}).items()],flush=True)
    page.reload(wait_until="domcontentloaded")
    check("Baseline persists after refresh",page.locator("#report").is_visible() and page.locator("#baseline").is_disabled())
    with page.expect_response(lambda r:r.url.endswith("/api/audit") and r.request.method=="POST",timeout=150000) as pending:
        page.locator("#after").click()
    followup=pending.value.json()
    check("Follow-up API succeeded",pending.value.ok)
    page.wait_for_function("document.querySelector('#status').textContent.includes('Follow-up saved')",timeout=15000)
    check("Identical ordered URLs",[x["url"] for x in baseline["coverage"]]==[x["url"] for x in followup["coverage"]])
    check("Comparison report displayed",page.get_by_role("heading",name="Website Modernisation Report").is_visible())
    print("Follow-up mobile/desktop scores:",[(k,(v or {}).get("score")) for k,v in followup.get("performance_details",{}).items()],flush=True)
    page.locator("#work").fill("Acceptance test only – no website changes performed.")
    page.locator("#remaining").fill("Validate on staff browser before client use.")
    page.locator("#qa-0").check()
    page.locator("#save-notes").click()
    check("Staff notes rendered",page.locator("#report").get_by_text("Acceptance test only – no website changes performed.",exact=True).is_visible())
    check("QA selection rendered",page.locator("#report").get_by_text("Verified: Desktop, tablet and mobile layouts checked",exact=True).is_visible())
    pdf=page.pdf(format="A4",print_background=True)
    check("Printable PDF produced",pdf.startswith(b"%PDF") and len(pdf)>5000)
    with page.expect_download() as dl:
        page.locator("#export").click()
    path=Path("tracker-test-backup.json")
    dl.value.save_as(path)
    project=json.loads(path.read_text())["project"]
    check("JSON backup contains both snapshots",len(project["snapshots"])==2)
    fresh=browser.new_context(accept_downloads=True,viewport={"width":390,"height":844},is_mobile=True,has_touch=True)
    mobile=fresh.new_page()
    mobile.goto(HOST+"/tracker",wait_until="domcontentloaded")
    mobile.locator("#import").set_input_files(path)
    mobile.wait_for_function("document.querySelector('#status').textContent.includes('Backup restored')")
    check("Backup restores in fresh mobile browser",mobile.get_by_role("heading",name="Website Modernisation Report").is_visible())
    check("No page-level horizontal overflow on mobile",mobile.evaluate("document.documentElement.scrollWidth <= innerWidth + 2"))
    check("No JavaScript page errors",not errors)
    old=page.goto(HOST+"/",wait_until="domcontentloaded")
    check("Original public checker loads",old and old.ok and page.locator("#audit").is_visible())
    browser.close()
