from osint_free import tools_analysis as ta

HTML = """<html><head><title>T</title>
<script>ga('create','UA-12345678-1'); gtag('config','G-ABCDE12345');</script></head>
<body><p>Contact press@example.org</p>
<a href="https://twitter.com/someorg">tw</a><a href="/about">about</a>
<script>var gtm='GTM-ABCD123'; var ad='ca-pub-1234567890123456';</script></body></html>"""


def test_similarity_identical_vs_different():
    text = "the quick brown fox jumps over the lazy dog again and again today"
    assert ta.similarity(text, text)["shingle_jaccard"] == 1.0
    other = "completely unrelated words describing a different subject matter entirely here"
    assert ta.similarity(text, other)["shingle_jaccard"] == 0.0


def test_extract_indicators(monkeypatch):
    monkeypatch.setattr(ta, "http_get", lambda url: ("https://site.test/", 200, HTML))
    out = ta.extract_indicators("https://site.test/")
    assert out["analytics_ids"]["google_analytics_ua"] == ["UA-12345678-1"]
    assert out["analytics_ids"]["google_tag_manager"] == ["GTM-ABCD123"]
    assert out["analytics_ids"]["adsense_publisher"] == ["ca-pub-1234567890123456"]
    assert "https://twitter.com/someorg" in out["social_links"]
    assert out["emails_on_page"] == ["press@example.org"]


def test_compare_pages_detects_copy(monkeypatch):
    page = "<p>" + "same long article text repeated across two sites to test copy detection " * 3 + "</p>"
    monkeypatch.setattr(ta, "http_get", lambda url: (url, 200, page))
    out = ta.compare_pages("https://a.test/", "https://b.test/")
    assert out["shingle_jaccard"] == 1.0
