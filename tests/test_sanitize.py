import json

import pytest

from fixbench import config, sanitize


def test_shape_hides_content_but_keeps_form():
    assert sanitize.shape("Hi José, room 42!") == "xx xxxx, xxxx 00!"


def test_json_text_masks_speech_and_keeps_structure():
    src = {"status": "good", "score": 81, "at": "2026-12-27 10:00:00", "words": [{"word": "salary", "ok": True}],
           "tip": "You said salary twice", "contact": "a@b.com"}
    out = json.loads(sanitize.apply("json_text", json.dumps(src), 1))
    assert (out["status"], out["score"], out["at"]) == ("good", 81, "2026-12-27 10:00:00")
    assert out["words"] == [{"word": "xxxxxx", "ok": True}]
    assert "salary" not in json.dumps(out) and "a@b.com" not in json.dumps(out)


def test_path_drops_query_and_tokens():
    assert sanitize.apply("path", "/api/v1/share/abcdefghij0123456789XY/view?email=a@b.com", 1) == "/api/v1/share/:token/view"


def test_hash_keeps_equality_only():
    a, b = (sanitize.apply("hash", v, 1) for v in ("order-1", "order-2"))
    assert a == sanitize.apply("hash", "order-1", 9) and a != b and "order" not in a


def test_new_or_unusable_columns_block_the_copy():
    live = {"users": {"email": False, "phone": True}, "secrets": {"token": False}}
    rules = {"users": {"email": "null", "old": "keep"}}
    assert sanitize.problems(live, {"secrets"}, rules) == [
        "users.email: cannot be null", "users.old: rule for a text column that does not exist", "users.phone: no rule"]


@pytest.mark.parametrize("line,hits", [("user1@example.test", 0), ("real@gmail.com", 1), ("by asha RAO here", 1), ("Asha Raoul", 0)])
def test_leak_scanner(line, hits):
    assert sanitize.LeakScanner({"Asha Rao", ""}).hits(line) == hits


def test_example_config_loads():
    p = config.load("example")
    assert p.rules["users"]["password_hash"] == "null" and "sessions" in p.skip_rows


def test_project_name_cannot_escape_folder():
    with pytest.raises(config.FixbenchError):
        config.load("../example")


def test_masked_email_passes_the_scanner():
    assert sanitize.LeakScanner(set()).hits(sanitize.shape("granted to real@gmail.com")) == 0
