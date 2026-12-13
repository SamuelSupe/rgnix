"""Check the rendered language switchers that MkDocs link validation cannot see."""

from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin
from xml.etree import ElementTree


class Switcher(HTMLParser):
    def __init__(self, page_url):
        super().__init__()
        self.page_url = page_url
        self.links = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "a" and "hreflang" in attributes:
            self.links[attributes["hreflang"]] = urljoin(self.page_url, attributes["href"])


site = Path("dist/docs")
urls = {}
for language, prefix in (("en", ""), ("zh-CN", "zh/")):
    sitemap = ElementTree.parse(site / prefix / "sitemap.xml")
    urls[language] = {item.text for item in sitemap.findall(".//{*}loc")}

if not urls["en"]:
    raise SystemExit("The English sitemap is empty")
base = min(urls["en"], key=len)
routes = {url.removeprefix(base) for url in urls["en"]}
if urls["zh-CN"] != {base + "zh/" + route for route in routes}:
    raise SystemExit("English and Chinese sitemaps must cover the same routes")

for route in routes:
    expected = {"en": base + route, "zh-CN": base + "zh/" + route}
    for url in expected.values():
        path = site / url.removeprefix(base) / "index.html"
        switcher = Switcher(url)
        switcher.feed(path.read_text(encoding="utf-8"))
        if switcher.links != expected:
            raise SystemExit(f"{path}: expected {expected}, got {switcher.links}")

print(f"Verified both language switchers on {len(routes)} page pairs")
