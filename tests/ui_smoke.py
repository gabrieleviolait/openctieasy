"""Browser-only smoke: no Tauri IPC and no Docker operations."""
from playwright.sync_api import sync_playwright
import os
import tempfile
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"),args=["--no-sandbox"])
    page=browser.new_page(viewport={"width":1200,"height":850})
    errors=[]
    page.on("pageerror",lambda e: errors.append(str(e)))
    page.goto("http://127.0.0.1:4173")
    page.get_by_role("heading",name="Il tuo centro di intelligence").wait_for()
    page.get_by_text("Anteprima browser:",exact=False).wait_for()
    page.get_by_role("button",name="Configura laboratorio").click()
    page.get_by_role("heading",name="Configura il laboratorio").wait_for()
    page.get_by_role("button",name="Installa OpenCTI").click()
    page.get_by_role("dialog").wait_for()
    page.get_by_role("button",name="Annulla").click()
    assert page.get_by_role("dialog").count()==0
    page.get_by_role("button",name="Sicurezza",exact=True).click()
    page.get_by_text("Windows DPAPI",exact=True).wait_for()
    page.get_by_role("button",name="Integrazioni",exact=True).click()
    page.get_by_role("heading",name="MITRE ATT&CK").first.wait_for()
    page.get_by_role("button",name="Accademia",exact=True).click()
    page.get_by_role("heading",name="Accademia CTI").wait_for()
    page.get_by_role("button",name="Italiano").click()
    page.get_by_role("heading",name="CTI Academy").wait_for()
    page.get_by_role("button",name="Overview").click()
    page.get_by_role("heading",name="Your intelligence workspace").wait_for()
    page.screenshot(path=os.path.join(tempfile.gettempdir(),"cti-forge-preview.png"))
    assert not errors,errors
    browser.close()
    print("Browser UI smoke passed: navigation, setup confirmation/cancel, language, security, integrations, academy.")
