import unittest
from unittest.mock import patch
from app import app, inspect

BASE = 'https://example.com'
def fake_fetch(url):
    if url.endswith('/robots.txt'):
        return url, 200, {'content-type':'text/plain'}, 'User-agent: *\nAllow: /'
    if url.endswith('/sitemap.xml'):
        return url, 200, {'content-type':'application/xml'}, '<urlset/>'
    if url.endswith('/missing'):
        return url, 404, {'content-type':'text/html'}, '<html>Missing</html>'
    html = '<html><head><title>Practice</title></head><body><nav><a href="/new">New page</a><a href="/about">About</a></nav><h1>Practice</h1></body></html>'
    return url, 200, {'content-type':'text/html'}, html

class TrackerTests(unittest.TestCase):
    @patch('app.fetch', side_effect=fake_fetch)
    def test_fixed_order_and_failed_url(self, fetch):
        urls=[BASE+'/',BASE+'/about',BASE+'/missing']
        result=inspect(urls[0],urls)
        self.assertEqual([c['url'] for c in result['coverage']],urls)
        self.assertEqual(result['coverage'][2]['status'],'HTTP error')
        self.assertNotIn(BASE+'/new',[p['url'] for p in result['pages']])

    @patch('app.fetch', side_effect=fake_fetch)
    def test_normal_audit_preserves_menu_sampling(self, fetch):
        result=inspect(BASE+'/')
        self.assertIn(BASE+'/new',[c['url'] for c in result['coverage']])

    def test_tracker_route_and_no_store(self):
        with app.test_client() as client:
            result=client.get('/tracker')
            self.assertEqual(result.status_code,200)
            self.assertIn('no-store',result.headers['Cache-Control'])
            self.assertIn(b'Website Improvement Tracker',result.data)

    def test_reject_cross_host_fixed_list(self):
        with app.test_client() as client:
            result=client.post('/api/tracker/audit',json={'url':BASE+'/', 'fixed_urls':[BASE+'/', 'https://other.example/']})
            self.assertEqual(result.status_code,400)

if __name__=='__main__':
    unittest.main()
