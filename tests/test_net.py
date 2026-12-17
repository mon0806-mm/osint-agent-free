import pytest

from osint_free import net


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.com/x",
        "http://127.0.0.1/",
        "http://localhost:8000",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
    ],
)
def test_blocks_unsafe_urls(url):
    with pytest.raises(ValueError):
        net.check_public(url)


def test_redirect_to_private_address_is_blocked(monkeypatch):
    class FakeRedirect:
        is_redirect = True
        headers = {"Location": "http://127.0.0.1/admin"}

        def close(self):
            pass

    monkeypatch.setattr(net.requests, "get", lambda *a, **k: FakeRedirect())
    with pytest.raises(ValueError):
        net.http_get("http://93.184.216.34/")
