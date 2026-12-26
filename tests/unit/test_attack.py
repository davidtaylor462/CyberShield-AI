import re

from intelligence.attack.catalogue import FILE, load


def test_catalogue_is_well_formed():
    techniques = load()
    assert 25 <= len(techniques) <= 40
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", key) for key in techniques)
    assert all(t.id == key and t.name and t.tactic for key, t in techniques.items())
    assert "T1078" in techniques
    text = FILE.read_text()
    assert "reproduced and distributed with the permission of The MITRE" in text
    assert "royalty-free license" in text
