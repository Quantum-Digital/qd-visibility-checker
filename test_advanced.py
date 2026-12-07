import os
import unittest
from unittest.mock import patch, Mock
os.environ.setdefault("FLASK_SECRET_KEY", "test-only-secret")
import app as module

class SearchConsoleTests(unittest.TestCase):
    def setUp(self):
        module.app.config.update(TESTING=True)
        self.client = module.app.test_client()
        with module.gsc_lock:
            module.gsc_sessions.clear()
    def login(self):
        with self.client.session_transaction() as s:
            s["gsc_sid"]="test-session"
        with module.gsc_lock:
            module.gsc_sessions["test-session"]={"token":"test-token","properties":[{"siteUrl":"sc-domain:example.com","permissionLevel":"siteOwner"}],"expires":module.time.monotonic()+300,"csrf":"test-csrf","last_report":0}
    def test_public_home(self):
        self.assertEqual(self.client.get("/").status_code,200)
    def test_unauthenticated(self):
        self.assertEqual(self.client.get("/api/gsc/properties").status_code,401)
        self.assertEqual(self.client.get("/advanced").status_code,302)
    def test_properties_and_privacy(self):
        self.login()
        r=self.client.get("/api/gsc/properties")
        self.assertEqual(r.status_code,200)
        self.assertNotIn("test-token",r.get_data(as_text=True))
        self.assertIn("no-store",r.headers["Cache-Control"])
        self.assertIn("frame-ancestors 'none'",r.headers["Content-Security-Policy"])
    def test_csrf(self):
        self.login()
        self.assertEqual(self.client.post("/api/gsc/report",json={}).status_code,403)
    def test_unlisted_property(self):
        self.login()
        r=self.client.post("/api/gsc/report",json={"site":"sc-domain:other.com","days":28,"device":"all"},headers={"X-CSRF-Token":"test-csrf"})
        self.assertEqual(r.status_code,403)
    @patch("app.requests.post")
    def test_report(self, post):
        self.login()
        response=Mock()
        response.json.return_value={"rows":[{"clicks":10,"impressions":100,"ctr":0.1,"position":3}]}
        post.return_value=response
        r=self.client.post("/api/gsc/report",json={"site":"sc-domain:example.com","days":28,"device":"MOBILE"},headers={"X-CSRF-Token":"test-csrf"})
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json["totals"]["clicks"],10)
        self.assertEqual(post.call_count,5)
        self.assertEqual(post.call_args.kwargs["json"]["dimensionFilterGroups"][0]["filters"][0]["expression"],"MOBILE")
    def test_disconnect(self):
        self.login()
        self.assertEqual(self.client.post("/api/gsc/disconnect",json={},headers={"X-CSRF-Token":"test-csrf"}).status_code,200)
        self.assertEqual(self.client.get("/api/gsc/properties").status_code,401)
if __name__=="__main__":
    unittest.main()
