import unittest
from unittest.mock import patch
from bs4 import BeautifulSoup
import app

class MenuAuditTests(unittest.TestCase):
    def test_navigation_priority_and_deduplication(self):
        html='<header><nav><a href="/">Home</a><a href="/services">Services</a><a href="/services/">Duplicate</a><a href="/contact">Contact</a><a href="https://elsewhere.example/">External</a><a href="/file.pdf">PDF</a></nav></header><main><a href="/article">Article</a></main><footer><nav><a href="/privacy">Privacy</a></nav></footer>'
        menu,other=app.menu_candidates(BeautifulSoup(html,'html.parser'),'https://example.com/')
        self.assertEqual([x['label'] for x in menu],['Home','Services','Contact'])
        self.assertEqual([x['label'] for x in other],['Article'])
    def test_top_level_before_submenus(self):
        html='<nav><ul><li><a href="/services">Services</a><ul><li><a href="/knee">Knee</a></li></ul></li><li><a href="/contact">Contact</a></li></ul></nav>'
        menu,_=app.menu_candidates(BeautifulSoup(html,'html.parser'),'https://example.com/')
        self.assertEqual([x['label'] for x in menu],['Services','Contact','Knee'])
    @patch('app.safe')
    @patch('app.fetch')
    def test_ten_page_cap_and_menu_order(self,fetch,safe):
        home='https://example.com/'
        html='<html><nav>'+''.join('<a href="/p'+str(i)+'">Page '+str(i)+'</a>' for i in range(12))+'</nav><h1>Home</h1></html>'
        headers={'content-type':'text/html'}
        fetch.return_value=(home,200,headers,html)
        def retrieve(url):
            if url.endswith('robots.txt'): return (url,404,{},'')
            if url.endswith('sitemap.xml'): return (url,404,{},'')
            return (url,200,headers,'<html><h1>Page</h1></html>')
        safe.side_effect=retrieve
        data=app.inspect(home)
        self.assertEqual(len(data['pages']),11)
        self.assertEqual(len(data['coverage']),11)
        self.assertEqual(data['coverage'][-1]['url'],home+'p9')
        self.assertEqual(data['menu_candidates'],12)
    @patch('app.safe')
    @patch('app.fetch')
    def test_blocked_targets_are_not_counted_as_assessed(self,fetch,safe):
        home='https://example.com/'
        fetch.return_value=(home,200,{'content-type':'text/html'},'<nav><a href="/blocked">Blocked</a></nav>')
        safe.side_effect=lambda url:(url,200,{'content-type':'text/plain'},'User-agent: *\nDisallow: /blocked') if url.endswith('robots.txt') else (url,404,{},'')
        data=app.inspect(home)
        self.assertEqual(len(data['pages']),1)
        self.assertIn('robots rules',data['coverage'][1]['status'])
        self.assertEqual(next(f for f in data['findings'] if f['id']=='1.08')['status'],'Not verified')
if __name__=='__main__':
    unittest.main()
