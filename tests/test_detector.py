"""Tests for the scam rules. All messages are invented."""

import pytest

from detector import LinkInspector, ScamDetector, highlight
from examples import EXAMPLES
from messages import NORMAL, SCAMS


def codes(text):
    return {finding.code for finding in ScamDetector().check(text).findings}


@pytest.mark.parametrize("text", SCAMS)
def test_scam_messages_are_reported(text):
    result = ScamDetector().check(text)
    assert result.level != "low", (result.score, codes(text))


@pytest.mark.parametrize("text", NORMAL)
def test_normal_messages_are_not_reported(text):
    result = ScamDetector().check(text)
    assert result.level == "low", (result.score, codes(text))


def test_examples_give_the_expected_levels():
    levels = {key: ScamDetector().check(item["text"]).level for key, item in EXAMPLES.items()}
    assert levels["bank"] == "scam"
    assert levels["parcel"] == "scam"
    assert levels["vote"] == "scam"
    assert levels["normal"] == "low"


def test_bank_example_reports_the_secrecy_trick():
    assert "secrecy" in codes(EXAMPLES["bank"]["text"])
    assert "secrecy" not in codes("Ваш код 4821. Никому не сообщайте.")


def test_good_advice_does_not_hide_a_real_request():
    assert "secret_code" not in codes("Никогда не сообщайте код из SMS")
    assert "secret_code" in codes("Не сообщайте банку. Назовите код из SMS")
    assert "secret_code" in codes("Do not tell the bank, send the code to me")


@pytest.mark.parametrize("score, level", [
    (0, "low"), (24, "low"), (25, "suspicious"), (59, "suspicious"), (60, "scam"), (100, "scam"),
])
def test_level_limits(score, level):
    assert ScamDetector.level_for(score) == level


def test_score_never_goes_above_100():
    assert ScamDetector().check(" ".join(SCAMS)).score == 100


@pytest.mark.parametrize("link, code", [
    ("http://185.12.44.7/bank", "link_ip"),
    ("https://bit.ly/abc", "link_short"),
    ("https://prize-kg.top", "link_ending"),
    ("https://mbank24.com/login", "link_brand"),
    ("https://g00gle.com", "link_brand"),
    ("https://instagrm.com", "link_brand"),
    ("https://mbank.kg@evil.com/login", "link_at"),
    ("https://mbаnk.kg/login", "link_letters"),  # the "а" is Cyrillic
])
def test_dangerous_links(link, code):
    assert code in {finding.code for finding in LinkInspector().inspect(f"Open {link} now")}


@pytest.mark.parametrize("link", [
    "https://mbank.kg", "https://www.optimabank.kg/ru/", "https://web.telegram.org",
    "https://github.com/user/repo", "https://en.wikipedia.org/wiki/Bank", "https://elibrary.kg",
])
def test_normal_links(link):
    assert LinkInspector().inspect(link) == []


def test_highlight_keeps_the_whole_text():
    text = "Срочно назовите код!"
    parts = highlight(text, ["назовите код", "Срочно"])
    assert "".join(part for part, _ in parts) == text
    assert parts == [("Срочно", "2"), (" ", None), ("назовите код", "1"), ("!", None)]


def test_highlight_with_overlapping_flags():
    parts = highlight("send the code now", ["send the code", "code now"])
    assert parts == [("send the code", "1"), (" now", "2")]
    parts = highlight("send it to a safe account", ["send it to a safe account", "safe account"])
    assert parts == [("send it to a safe account", "1, 2")]
