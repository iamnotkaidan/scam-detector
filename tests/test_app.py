"""Tests for the pages, the input errors and the database."""

import sqlite3

import pytest

from app import MAX_LENGTH, create_app
from privacy import hide_personal_data

SCAM = "Это служба безопасности банка. Срочно назовите код из SMS!"


@pytest.fixture
def client(tmp_path):
    return create_app(tmp_path).test_client()


def rows(folder, table):
    connection = sqlite3.connect(folder / "scam_detector.db")
    try:
        return connection.execute(f"SELECT * FROM {table}").fetchall()
    finally:
        connection.close()


@pytest.mark.parametrize("path", ["/", "/history", "/stats", "/?example=bank", "/?example=unknown"])
def test_pages_open(client, path):
    assert client.get(path).status_code == 200


def test_check_shows_level_and_reasons(client):
    page = client.post("/check", data={"message": SCAM}, follow_redirects=True).text
    assert "Likely a scam" in page
    assert "Asks for a code, PIN or card details" in page
    assert "<mark>назовите код" in page


@pytest.mark.parametrize("message, error", [
    ("", "The field is empty"),
    ("   \n ", "The field is empty"),
    ("12345 67890 !!!", "There are no words here"),
    ("Привет", "This is too short"),
    ("a" * (MAX_LENGTH + 1), "This is too long"),
])
def test_wrong_input_shows_a_message(client, message, error):
    response = client.post("/check", data={"message": message})
    assert response.status_code == 400
    assert error in response.text


def test_missing_field_and_huge_request_do_not_crash(client):
    assert client.post("/check").status_code == 400
    assert client.post("/check", data={"message": "a" * 300_000}).status_code == 413


@pytest.mark.parametrize("path", ["/check/999", "/check/abc", "/nothing"])
def test_unknown_page(client, path):
    response = client.get(path)
    assert response.status_code == 404
    assert "This page does not exist" in response.text


def test_html_in_a_message_is_not_executed(client):
    page = client.post("/check", data={"message": "<script>alert(1)</script> hello there"},
                       follow_redirects=True).text
    assert "<script>alert" not in page
    assert "&lt;script&gt;" in page


def test_data_is_still_there_after_restart(tmp_path):
    first = create_app(tmp_path).test_client()
    address = first.post("/check", data={"message": SCAM}).headers["Location"]
    cookie = first.get_cookie("session")

    second = create_app(tmp_path).test_client()  # a new app with the same folder
    second.set_cookie("session", cookie.value)
    assert "Likely a scam" in second.get(address).text
    assert "Это служба безопасности" in second.get("/history").text


def test_tables_are_connected(client, tmp_path):
    address = client.post("/check", data={"message": SCAM}).headers["Location"]
    check_id = rows(tmp_path, "checks")[0][0]
    findings = rows(tmp_path, "findings")
    assert len(findings) >= 3
    assert {finding[1] for finding in findings} == {check_id}

    client.post(f"{address}/delete")
    assert rows(tmp_path, "checks") == []
    assert rows(tmp_path, "findings") == []


def test_visitors_cannot_see_or_delete_other_checks(tmp_path):
    app = create_app(tmp_path)
    owner, stranger = app.test_client(), app.test_client()
    address = owner.post("/check", data={"message": SCAM}).headers["Location"]
    assert stranger.get(address).status_code == 404
    assert stranger.post(f"{address}/delete").status_code == 404
    assert "Это служба" not in stranger.get("/history").text
    assert owner.get(address).status_code == 200


def test_stats_count_everyone_but_show_no_text(tmp_path):
    app = create_app(tmp_path)
    app.test_client().post("/check", data={"message": SCAM})
    app.test_client().post("/check", data={"message": "Привет, завтра идём в кино?"})
    page = app.test_client().get("/stats").text
    assert "2 messages checked" in page
    assert "Это служба" not in page


@pytest.mark.parametrize("text, hidden", [
    ("Call +996 555 123456 now", "Call +*** *** ****56 now"),
    ("Карта 4000 1234 5678 9010", "Карта **** **** **** **10"),
    ("Write to someone@example.com", "Write to s***@example.com"),
    ("Ваш код: 482193", "Ваш код: ******"),
    ("Your code is 4821.", "Your code is ****."),
    ("Аудитория 204 в 10:00, 5000 сом", "Аудитория 204 в 10:00, 5000 сом"),
    ("https://mbank.kg@evil.com", "https://mbank.kg@evil.com"),
])
def test_personal_data_is_hidden(text, hidden):
    assert hide_personal_data(text) == hidden


def test_personal_data_is_not_saved(client, tmp_path):
    client.post("/check", data={"message": "Позвоните мне срочно: +996 555 123456"})
    assert "123456" not in rows(tmp_path, "checks")[0][3]
