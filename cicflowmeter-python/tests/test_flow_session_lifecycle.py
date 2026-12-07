import threading

from cicflowmeter.flow_session import FlowSession


class DummyWriter:
    def __init__(self):
        self.records = []

    def write(self, data):
        self.records.append(data)

    def close(self):
        pass


def test_to_packet_list_does_not_deadlock(monkeypatch):
    writer = DummyWriter()

    monkeypatch.setattr(
        "cicflowmeter.flow_session.output_writer_factory",
        lambda *args, **kwargs: writer,
    )

    session = FlowSession()

    result = {}
    errors = []

    def run():
        try:
            result["packets"] = session.toPacketList()
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout=2)

    assert not thread.is_alive(), "toPacketList() deadlocked"
    assert not errors, f"toPacketList() raised: {errors}"

class FailingWriter:
    def write(self, data):
        raise RuntimeError("Simulated delivery failure")

    def close(self):
        pass


def test_failed_delivery_preserves_flow(monkeypatch):
    writer = FailingWriter()

    monkeypatch.setattr(
        "cicflowmeter.flow_session.output_writer_factory",
        lambda *args, **kwargs: writer,
    )

    session = FlowSession()
    packet = (
        __import__("scapy.layers.l2", fromlist=["Ether"]).Ether()
        / __import__("scapy.layers.inet", fromlist=["IP"]).IP(
            src="192.168.1.10", dst="192.168.1.20"
        )
        / __import__("scapy.layers.inet", fromlist=["TCP"]).TCP(
            sport=12345, dport=80
        )
    )
    packet.time = 1000.0

    session.process(packet)
    assert len(session.flows) == 1

    with __import__('pytest').raises(RuntimeError, match="Simulated delivery failure"):
        session.garbage_collect(None)

    assert len(session.flows) == 1

def test_packet_arriving_during_delivery_preserves_updated_flow(monkeypatch):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether

    class UpdatingWriter:
        def __init__(self):
            self.records = []
            self.callback = None

        def write(self, data):
            self.records.append(data)
            if self.callback is not None:
                callback = self.callback
                self.callback = None
                callback()

        def close(self):
            pass

    writer = UpdatingWriter()

    monkeypatch.setattr(
        "cicflowmeter.flow_session.output_writer_factory",
        lambda *args, **kwargs: writer,
    )

    session = FlowSession()

    def make_packet(timestamp, sport=12345):
        packet = (
            Ether()
            / IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(sport=sport, dport=80)
        )
        packet.time = timestamp
        return packet

    session.process(make_packet(1000.0))
    assert len(session.flows) == 1

    writer.callback = lambda: session.process(make_packet(1001.0))

    session.garbage_collect(None)

    assert len(writer.records) == 1
    assert len(session.flows) == 1, (
        "GC removed a flow that received another packet during delivery"
    )

    session.garbage_collect(None)

    assert len(writer.records) == 2
    assert len(session.flows) == 0

def test_close_flushes_pending_flows_and_closes_writer_once(monkeypatch):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether

    class TrackingWriter:
        def __init__(self):
            self.records = []
            self.close_count = 0

        def write(self, data):
            self.records.append(data)

        def close(self):
            self.close_count += 1

    writer = TrackingWriter()

    monkeypatch.setattr(
        "cicflowmeter.flow_session.output_writer_factory",
        lambda *args, **kwargs: writer,
    )

    session = FlowSession()

    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12345, dport=80)
    )
    packet.time = 1000.0
    session.process(packet)

    session.close()

    assert len(writer.records) == 1
    assert len(session.flows) == 0
    assert writer.close_count == 1
    assert session._closed is True

    session.close()
    assert writer.close_count == 1


def test_close_failure_preserves_flow_and_allows_retry(monkeypatch):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether

    class RetryWriter:
        def __init__(self):
            self.records = []
            self.close_count = 0
            self.fail = True

        def write(self, data):
            if self.fail:
                raise RuntimeError("Simulated delivery failure")
            self.records.append(data)

        def close(self):
            self.close_count += 1

    writer = RetryWriter()

    monkeypatch.setattr(
        "cicflowmeter.flow_session.output_writer_factory",
        lambda *args, **kwargs: writer,
    )

    session = FlowSession()

    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12345, dport=80)
    )
    packet.time = 1000.0
    session.process(packet)

    import pytest

    with pytest.raises(RuntimeError, match="Simulated delivery failure"):
        session.close()

    assert len(session.flows) == 1
    assert writer.close_count == 0
    assert session._closed is False

    writer.fail = False
    session.close()

    assert len(writer.records) == 1
    assert len(session.flows) == 0
    assert writer.close_count == 1
    assert session._closed is True


def test_to_packet_list_propagates_delivery_failure(monkeypatch):
    writer = FailingWriter()

    monkeypatch.setattr(
        "cicflowmeter.flow_session.output_writer_factory",
        lambda *args, **kwargs: writer,
    )

    session = FlowSession()

    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether

    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12345, dport=80)
    )
    packet.time = 1000.0
    session.process(packet)

    import pytest

    with pytest.raises(RuntimeError, match="Simulated delivery failure"):
        session.toPacketList()

    assert len(session.flows) == 1
    assert session._closed is False

