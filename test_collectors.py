import pytest
from osint_platform.collectors import validate_public_url, CollectionError, compare_texts

def test_rejects_non_http():
    with pytest.raises(CollectionError):
        validate_public_url("file:///etc/passwd")

def test_rejects_credentials():
    with pytest.raises(CollectionError):
        validate_public_url("https://user:pass@example.com")

def test_similarity_is_bounded():
    result=compare_texts("alpha beta gamma","alpha beta delta")
    assert 0 <= result["token_jaccard"] <= 1
    assert 0 <= result["sequence_similarity"] <= 1
