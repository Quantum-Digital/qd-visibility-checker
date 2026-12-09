import unittest
from bs4 import BeautifulSoup
from app import app

class CombinedLandingTests(unittest.TestCase):
    def test_combined_page(self):
        with app.test_client() as client:
            response = client.get('/')
            self.assertEqual(response.status_code, 200)
            soup = BeautifulSoup(response.data, 'html.parser')
            self.assertEqual(len(soup.select('form#audit')), 1)
            self.assertEqual(len(soup.select('#url')), 1)
            self.assertEqual(len(soup.select('#run')), 1)
            self.assertEqual(len(soup.select('#report')), 1)
            main = soup.select_one('main')
            children = main.find_all(recursive=False)
            audit = main.select_one('.hero')
            advanced = next(x for x in children if x.name == 'section' and 'Advanced Google Search visibility assessment' in x.get_text())
            tracker = main.select_one('#improvement-tracker')
            services = next(x for x in children if x.name == 'section' and 'Go beyond a preliminary website check' in x.get_text())
            self.assertLess(children.index(audit), children.index(advanced))
            self.assertLess(children.index(advanced), children.index(tracker))
            self.assertLess(children.index(tracker), children.index(services))
            self.assertEqual(len(tracker.select('.qd-step')), 4)
            link = tracker.select_one('a.cta')
            self.assertEqual(link['href'], '/tracker#controls')
            self.assertEqual(link['target'], '_blank')
            self.assertIn('noopener', link['rel'])
            self.assertTrue(advanced.select_one('a[href="/oauth/login"]'))
            self.assertTrue(client.get('/static/qd-design.css?v=3').status_code == 200)

    def test_tracker_remains_available(self):
        with app.test_client() as client:
            response = client.get('/tracker')
            self.assertEqual(response.status_code, 200)
            soup = BeautifulSoup(response.data, 'html.parser')
            self.assertIsNotNone(soup.select_one('#project-form'))
            self.assertIsNotNone(soup.select_one('#controls'))

if __name__ == '__main__':
    unittest.main()
