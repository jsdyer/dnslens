"""Exercise the built comparison at a project path with controlled DNS replies."""
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import os
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1] / 'dist'
BASE = 'https://coolcode.ca/dnslens/compare-resolvers/'


def check(browser, width):
    page = browser.new_page(viewport={'width': width, 'height': 800})
    queries, errors = [], []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def serve(route):
        u = urlsplit(route.request.url)
        if u.hostname in ('dns.google', 'cloudflare-dns.com'):
            q = parse_qs(u.query)
            name, kind = q['name'][0], int(q['type'][0])
            queries.append((u.hostname, name, kind))
            google = u.hostname == 'dns.google'
            if name == 'failure.example' and google:
                route.abort()
                return
            answers = []
            if kind == 1:
                answers.append(dict(name=name, type=1, TTL=20 if google else 40,
                                    data='192.0.2.2' if name == 'canada.ca' and google else '192.0.2.1'))
            route.fulfill(json={'Status': 0, 'Answer': answers}, headers={'Access-Control-Allow-Origin': '*'})
        elif u.hostname == 'coolcode.ca' and u.path.startswith('/dnslens/'):
            path = ROOT / u.path.removeprefix('/dnslens/')
            route.fulfill(path=str(path / 'index.html' if path.is_dir() else path))
        else:
            route.abort()

    page.route('**/*', serve)
    page.goto(BASE)
    compare = page.get_by_role('button', name='Compare both')
    expect(compare).to_be_visible()
    expect(page.locator('#verdict')).to_contain_text('agree on every query')
    assert len(queries) == 16
    expect(page.locator('#comparison-pairs details').first.locator('.resolver-column').first).to_be_visible()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert page.locator('link[rel="icon"]').get_attribute('href') == '../lens.svg'
    page.fill('#find-record', '192.0.2.1')
    expect(page.locator('#records details:visible')).to_have_count(2)
    page.select_option('#reply-filter', 'quiet')
    expect(page.locator('#record-count')).to_contain_text('0 of 8')
    page.fill('#find-record', '')
    expect(page.locator('#records details:visible')).to_have_count(6)
    assert len(queries) == 16
    queries.clear()
    page.get_by_role('button', name='Canada.ca IPv4').click()
    expect(page.locator('#verdict')).to_contain_text('differed on 1 of 1')
    expect(page.locator('#reply-filter')).to_have_value('')
    expect(page.locator('#records details:visible')).to_have_count(1)
    assert sorted(queries) == [(h, 'canada.ca', 1) for h in ('cloudflare-dns.com', 'dns.google')]
    expect(page.get_by_text('Only in this reply')).to_have_count(2)
    shared = page.locator('#share').get_attribute('href')
    assert shared == BASE + '#host=canada.ca&mode=record&type=A'
    page.goto('about:blank')
    queries.clear()
    page.goto(shared)
    expect(page.locator('#state')).to_contain_text('Shared lookup ready')
    assert not queries
    expect(page.locator('#host')).to_have_value('canada.ca')
    page.locator('#host').fill('failure.example')
    compare.click()
    expect(page.locator('#verdict')).to_contain_text('No query returned two usable replies')
    expect(page.locator('#comparison-pairs')).to_contain_text('Request failed')
    page.goto(BASE.removesuffix('compare-resolvers/'))
    expect(page.locator('#resolver')).to_be_enabled()
    page.locator('#resolver').select_option('both')
    expect(compare).to_be_visible()
    assert not errors, errors
    page.close()


if __name__ == '__main__':
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH'))
        for width in (360, 1280):
            check(browser, width)
        browser.close()
    print('Resolver comparison checks passed')
