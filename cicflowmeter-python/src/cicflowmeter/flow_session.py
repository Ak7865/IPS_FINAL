import threading
from scapy.packet import Packet
from scapy.sessions import DefaultSession
from scapy.layers.inet import TCP

from cicflowmeter.writer import output_writer_factory

from .constants import EXPIRED_UPDATE, PACKETS_PER_GC
from .features.context import PacketDirection, get_packet_flow_key
from .flow import Flow
from .utils import get_logger


class FlowSession(DefaultSession):
    """Creates a list of network flows."""

    def __init__(
        self, output_mode=None, output=None, fields=None, verbose=False, *args, **kwargs
    ):
        self.flows: dict[tuple, Flow] = {}
        self.verbose = verbose
        self.fields = fields
        self.output_mode = output_mode
        self.output = output
        self.logger = get_logger(self.verbose)
        self.packets_count = 0
        self.expired_update = EXPIRED_UPDATE
        self.output_writer = output_writer_factory(self.output_mode, self.output)

        # NEW: lock protecting self.flows
        self._lock = threading.Lock()
        
        self._gc_lock = threading.RLock()
        self._closed = False

        super(FlowSession, self).__init__(*args, **kwargs)

    def toPacketList(self):
        self.close()
        return []

    def close(self):
        """Flush pending flows and close the writer after successful delivery."""
        with self._gc_lock:
            if self._closed:
                return

            self.flush_flows()
            self.output_writer.close()
            self._closed = True

    def process(self, pkt: Packet):
        """
        Process a packet while coordinating flow lookup and updates
        with garbage collection.
        """
        self.logger.debug(f"Packet {self.packets_count}: {pkt}")

        if "TCP" not in pkt and "UDP" not in pkt:
            return None

        try:
            forward_key = get_packet_flow_key(pkt, PacketDirection.FORWARD)
        except Exception:
            return None

        direction = PacketDirection.FORWARD
        packet_flow_key = forward_key
        count = 0
        flow_created = False
        collect_fin = False
        flow = None
        flow_locked = False

        with self._lock:
            self.packets_count += 1

            flow = self.flows.get((forward_key, 0))

            if flow is None:
                direction = PacketDirection.REVERSE
                packet_flow_key = get_packet_flow_key(
                    pkt, PacketDirection.REVERSE
                )
                flow = self.flows.get((packet_flow_key, 0))

            if flow is None:
                direction = PacketDirection.FORWARD
                packet_flow_key = forward_key
                flow = Flow(pkt, direction)
                self.flows[(packet_flow_key, 0)] = flow
                flow_created = True
            else:
                flow._lock.acquire()
                flow_locked = True

                try:
                    if (pkt.time - flow.latest_timestamp) > self.expired_update:
                        expired = self.expired_update

                        while (pkt.time - flow.latest_timestamp) > expired:
                            count += 1
                            expired += self.expired_update

                            candidate = self.flows.get(
                                (packet_flow_key, count)
                            )

                            if candidate is None:
                                flow._lock.release()
                                flow_locked = False

                                flow = Flow(pkt, direction)
                                self.flows[(packet_flow_key, count)] = flow
                                flow_created = True
                                break

                            if candidate is not flow:
                                candidate._lock.acquire()
                                flow._lock.release()
                                flow = candidate

                    elif TCP in pkt and "F" in pkt[TCP].flags:
                        collect_fin = True

                except Exception:
                    if flow_locked:
                        flow._lock.release()
                    raise

        if not flow_created:
            try:
                flow.add_packet(pkt, direction)
            finally:
                if flow_locked:
                    flow._lock.release()

        if collect_fin:
            self.garbage_collect(pkt.time)
            return None

        if (
            self.packets_count % PACKETS_PER_GC == 0
            or flow.duration > 120
        ):
            self.garbage_collect(pkt.time)

        return None

    def get_flows(self):
        """Return a stable snapshot of the current flows."""
        with self._lock:
            return list(self.flows.values())

    def garbage_collect(self, latest_time) -> None:
        """Deliver eligible snapshots without lock-order inversion."""
        with self._gc_lock:
            with self._lock:
                items = list(self.flows.items())

            for key, flow in items:
                with self._lock:
                    if self.flows.get(key) is not flow:
                        continue
                    flow._lock.acquire()

                try:
                    if (
                        latest_time is not None
                        and latest_time - flow.latest_timestamp
                        < self.expired_update
                        and flow.duration < 90
                    ):
                        continue

                    data = flow.get_data(self.fields)
                    version = flow._version
                finally:
                    flow._lock.release()

                # Network or file I/O occurs without either flow lock
                # or session dictionary lock held.
                self.output_writer.write(data)

                # Reacquire locks only in session -> flow order.
                with self._lock:
                    if self.flows.get(key) is not flow:
                        continue

                    with flow._lock:
                        if flow._version == version:
                            del self.flows[key]

                self.logger.debug(
                    f"Flow Collected! Remain Flows = {len(self.flows)}"
                )

    def flush_flows(self):
        """Deliver remaining snapshots without discarding failed data."""
        with self._gc_lock:
            with self._lock:
                items = list(self.flows.items())

            for key, flow in items:
                with self._lock:
                    if self.flows.get(key) is not flow:
                        continue
                    flow._lock.acquire()

                try:
                    data = flow.get_data(self.fields)
                    version = flow._version
                finally:
                    flow._lock.release()

                self.output_writer.write(data)

                with self._lock:
                    if self.flows.get(key) is not flow:
                        continue

                    with flow._lock:
                        if flow._version == version:
                            del self.flows[key]
