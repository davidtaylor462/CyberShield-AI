import pytest

from agents.threat_intelligence.indicators import extract_indicators
from intelligence.sharing import domain_list, internal_domain, shareable_ip
from tests.conftest import make_settings
from tests.factories import alert

URLS = {"app": "a", "migration": "m", "tools": "t", "responder": "r"}

SHA256 = "b" * 64


def shared(internal=(), **fields):
    found = extract_indicators(alert(**fields), internal)
    return {i.value for i in found if i.shareable}


def test_domains_written_as_url_email_or_field_are_shareable():
    values = shared(
        description="see https://Evil.Example-Real.com./p?q=1 and mail a@evil-real.net",
        raw={"domain": "evil-real.org"},
    )
    assert values == {"evil.example-real.com", "evil-real.net", "evil-real.org"}


def test_dotted_words_and_internal_names_are_not_shareable():
    fields = {"description": "user john.smith ran svc.backup from https://db01.corp.local/x"}
    assert shared(**fields) == set()
    found = {i.value for i in extract_indicators(alert(**fields))}
    assert {
        "john.smith",
        "svc.backup",
        "db01.corp.local",
    } <= found  # the mock still sees them


def test_owner_listed_domains_are_not_shared():
    fields = {"description": "https://intranet.acme.com/login"}
    assert shared(**fields) == {"intranet.acme.com"}
    assert shared(("acme.com",), **fields) == set()
    assert shared(("ACME.com.",), **fields) == set()


def test_only_the_host_of_a_url_is_shared():
    url = "https://user:pw@evil-real.com/x?next=https://intranet.acme.com"
    assert shared(description=url) == {"evil-real.com"}


def test_hashes_are_shared_only_from_fields_named_for_them():
    for key in ("sha256", "SHA256", "file_hash"):
        assert shared(raw={key: SHA256}) == {SHA256}
    assert shared(raw={"files": [{"md5": "c" * 32, "sha1": "d" * 40}]}) == {"c" * 32, "d" * 40}
    assert shared(description=f"hash {SHA256}", raw={"session_id": "e" * 64}) == set()


def test_only_public_addresses_are_shared():
    text = "8.8.8.8 10.0.0.1 198.51.100.23"
    assert shared(description=text) == {"8.8.8.8"}
    assert shareable_ip("8.8.8.8") and not shareable_ip("nonsense")


def test_internal_suffixes():
    for name in ("a.local", "a.internal", "a.LAN.", "a.corp", "x.home.arpa", "a.test", "localhost"):
        assert internal_domain(name, ()), name
    assert not internal_domain("acme.com", ())
    assert not internal_domain("notacme.com", ("acme.com",))


@pytest.mark.parametrize(
    "written",
    [".acme.com", "*.acme.com", "other.org;acme.com", "other.org acme.com\n", "ACME.com."],
)
def test_the_internal_list_is_read_however_it_is_written(written):
    assert internal_domain("intranet.acme.com", domain_list(written))


@pytest.mark.parametrize("written", ["https://acme.com", "acme.com/x", "user@acme.com", "a*.com"])
def test_an_entry_that_is_not_a_domain_is_refused(written):
    with pytest.raises(ValueError, match="INTERNAL_DOMAINS"):
        domain_list(written)
    with pytest.raises(ValueError, match="INTERNAL_DOMAINS"):
        make_settings(URLS, internal_domains=written)


def test_directory_domains_are_not_shared():
    for parent in ("user", "host", "source", "account"):
        assert shared(raw={parent: {"domain": "hq.acme-real.com"}}) == set(), parent
    assert shared(raw={"url": {"domain": "evil-real.com"}}) == {"evil-real.com"}
    for name in ("db01.localdomain", "a.intranet", "b.private", "c.home"):
        assert shared(description=f"https://{name}/") == set(), name


@pytest.mark.parametrize("parent", ["password", "api_key", "tls", "certificate", "session"])
def test_a_secret_or_certificate_hash_is_not_shared(parent):
    assert shared(raw={parent: {"md5": "c" * 32}}) == set()
    assert shared(raw={parent: {"hash": {"sha1": "d" * 40}}}) == set()
    assert shared(raw={"file": {"hash": {"sha1": "d" * 40}}}) == {"d" * 40}


def test_translated_addresses_are_not_shared():
    for value in ("64:ff9b::a00:1", "64:ff9b:1::a00:1"):
        assert not shareable_ip(value), value
    assert shareable_ip("2001:4860:4860::8888")
