import pytest
import requests

from cicflowmeter.writer import HttpWriter


class DummyResponse:
    def __init__(self, error=None):
        self.error = error

    def raise_for_status(self):
        if self.error:
            raise self.error


def test_http_writer_success(monkeypatch):
    writer = HttpWriter("http://localhost:8765/flow")
    calls = []

    def fake_post(url, json, timeout):
        calls.append((url, json, timeout))
        return DummyResponse()

    monkeypatch.setattr(writer.session, "post", fake_post)

    payload = {"dst_port": 80, "tot_fwd_pkts": 5}
    writer.write(payload)

    assert calls == [
        ("http://localhost:8765/flow", payload, 5)
    ]


def test_http_writer_propagates_http_error(monkeypatch):
    writer = HttpWriter("http://localhost:8765/flow")

    def fake_post(url, json, timeout):
        return DummyResponse(
            requests.exceptions.HTTPError("HTTP 500")
        )

    monkeypatch.setattr(writer.session, "post", fake_post)

    with pytest.raises(requests.exceptions.HTTPError, match="HTTP 500"):
        writer.write({"dst_port": 80})


def test_http_writer_propagates_connection_error(monkeypatch):
    writer = HttpWriter("http://localhost:8765/flow")

    def fake_post(url, json, timeout):
        raise requests.exceptions.ConnectionError("Server unavailable")

    monkeypatch.setattr(writer.session, "post", fake_post)

    with pytest.raises(
        requests.exceptions.ConnectionError,
        match="Server unavailable",
    ):
        writer.write({"dst_port": 80})


def test_http_writer_rejects_write_after_close():
    writer = HttpWriter("http://localhost:8765/flow")
    writer.close()

    with pytest.raises(ValueError, match="closed"):
        writer.write({"dst_port": 80})
