import threading

import pytest

from cicflowmeter import sniffer as sniffer_module


def test_create_sniffer_failure_cleans_up_session(monkeypatch):
    created = {}
    gc_thread = threading.Thread(target=lambda: None)
    gc_thread.start()

    class DummySession:
        def __init__(self, **kwargs):
            self.expired_update = None
            self.closed = False

        def process(self, packet):
            pass

        def close(self):
            self.closed = True

    def start_gc(session, interval):
        session._gc_thread = gc_thread
        session._gc_stop = threading.Event()
        created["session"] = session

    def fail_sniffer(**kwargs):
        raise RuntimeError("Simulated sniffer construction failure")

    monkeypatch.setattr(sniffer_module, "FlowSession", DummySession)
    monkeypatch.setattr(sniffer_module, "_start_periodic_gc", start_gc)
    monkeypatch.setattr(sniffer_module, "AsyncSniffer", fail_sniffer)

    with pytest.raises(
        RuntimeError,
        match="Simulated sniffer construction failure",
    ):
        sniffer_module.create_sniffer(
            input_file=None,
            input_interface="eth0",
            output_mode="flow",
            output="unused.csv",
        )

    session = created["session"]
    assert session._gc_stop.is_set()
    assert not gc_thread.is_alive()
    assert session.closed
