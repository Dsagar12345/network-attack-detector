"""Turns packets into connections.

A connection is everything that two programs send each other: same addresses, same ports,
same protocol. This runs once for every packet, so it is written for speed.
"""

import struct
from array import array
from collections import Counter, OrderedDict, defaultdict, deque

IDLE = 30  # after this many seconds without a packet, a connection is over
LONGEST = 60  # a longer one is cut here, so that a slow attack is noticed before it ends
LINGER = 1  # a few late packets may follow the goodbye
MOST_PACKETS = 20_000  # these two protect the detector's memory during a flood
MOST_CONNECTIONS = 200_000
WINDOW = 60  # "around a connection" means: in the last 60 seconds
PAUSE = 600  # calls to the same service belong together until there is a pause of ten minutes
COPY = 0.001  # the same packet again within a millisecond is a copy, made by the switch

Service = tuple[bytes, int, int]  # the target's address, the port, the protocol

ICMP, TCP, UDP, ICMP6 = 1, 6, 17, 58
FIN, SYN, RST, PSH, ACK, BACK = 1, 2, 4, 8, 16, 256  # TCP's flags. BACK is mine: this packet is from the target

IPV4, IPV6, VLAN = b"\x08\x00", b"\x86\xdd", (b"\x81\x00", b"\x88\xa8")
_ipv4 = struct.Struct(">BxHxxHxB2x4s4s").unpack_from
_ipv6 = struct.Struct(">4xHBx16s16s").unpack_from
_tcp = struct.Struct(">HH8xBB").unpack_from
_udp = struct.Struct(">HH4x").unpack_from


class Connection:
    __slots__ = (
        "around",
        "flags",
        "last",
        "mark",
        "marked",
        "over",
        "port",
        "protocol",
        "sizes",
        "source",
        "source_port",
        "target",
        "times",
    )

    def __init__(self, source: bytes, target: bytes, source_port: int, port: int, protocol: int, time: float) -> None:
        self.source, self.target, self.source_port, self.port, self.protocol = (
            source,
            target,
            source_port,
            port,
            protocol,
        )
        self.times, self.sizes, self.flags = array("d"), array("H"), array("H")  # one entry per packet
        self.last, self.over, self.mark, self.marked = time, 0, b"", 0.0
        self.around: tuple[float, ...] = ()


class Habit:
    """How one computer uses one service. People are irregular, and programs are not."""

    __slots__ = ("calls", "gap", "last", "received", "same", "sent", "wobble")

    def __init__(self, time: float) -> None:
        self.last, self.calls, self.gap, self.wobble = time, 1, 0.0, 0.0
        self.sent, self.received, self.same = -1, -1, 0.0

    def call(self, time: float) -> None:
        gap, self.last = time - self.last, time
        self.calls += 1
        weight = max(1 / (self.calls - 1), 0.1)  # an average in which the last ten calls count most
        self.wobble += weight * (abs(gap - (self.gap if self.calls > 2 else gap)) - self.wobble)
        self.gap += weight * (gap - self.gap)

    def compare(self, sent: int, received: int) -> None:
        """Was this call as big as the one before? Password guessing, floods and bots repeat themselves."""
        alike = abs(sent - self.sent) <= 16 + sent // 20 and abs(received - self.received) <= 16 + received // 20
        self.same += 0.2 * (alike - self.same)
        self.sent, self.received = sent, received

    def regular(self) -> float:
        """1 is a clock, and 0 is a person, or too early to say."""
        return max(0.0, 1 - self.wobble / self.gap) if self.calls > 5 and self.gap > 0 else 0.0


class Surroundings:
    """Counts what every computer did in the last minute, because one connection alone often looks harmless."""

    def __init__(self) -> None:
        self.started: deque[tuple[float, bytes, Service]] = deque()
        self.finished: deque[tuple[float, bytes, bool]] = deque()
        self.services: defaultdict[bytes, Counter[Service]] = defaultdict(Counter)  # source -> which services it called
        self.hosts: defaultdict[bytes, Counter[bytes]] = defaultdict(Counter)  # source -> which computers it called
        self.callers: defaultdict[Service, Counter[bytes]] = defaultdict(Counter)  # service -> who called it
        self.calls: Counter[Service] = Counter()  # service -> how many calls it got
        self.open: Counter[tuple[bytes, Service]] = Counter()  # source and service -> connections that are still open
        self.ended: Counter[bytes] = Counter()  # source -> how many of its connections ended
        self.silent: Counter[bytes] = Counter()  # source -> how many of these got no data back
        self.habits: OrderedDict[tuple[bytes, Service], Habit] = (
            OrderedDict()
        )  # source and service -> its habit, the latest call last

    def start(self, time: float, source: bytes, service: Service) -> None:
        self.started.append((time, source, service))
        self.services[source][service] += 1
        self.hosts[source][service[0]] += 1
        self.callers[service][source] += 1
        self.calls[service] += 1
        self.open[source, service] += 1
        habit = self.habits.get((source, service))
        if habit is None:
            self.habits[source, service] = Habit(time)
        else:
            habit.call(time)
            self.habits.move_to_end((source, service))

    def finish(self, time: float, source: bytes, service: Service, sent: int, received: int) -> None:
        self.finished.append((time, source, not received))
        self.ended[source] += 1
        self.silent[source] += not received
        self._less(self.open, (source, service))
        if habit := self.habits.get((source, service)):
            habit.compare(sent, received)

    def forget(self, now: float, most: int = MOST_CONNECTIONS) -> None:
        """Drops what is too old, or too much."""
        started, finished, habits, before = self.started, self.finished, self.habits, now - WINDOW
        while started and (started[0][0] < before or len(started) > most):
            _, source, service = started.popleft()
            pairs: tuple[tuple[dict, object, object], ...] = (
                (self.services, source, service),
                (self.hosts, source, service[0]),
                (self.callers, service, source),
            )
            for table, first, second in pairs:
                self._less(table[first], second)
                if not table[first]:
                    del table[first]
            self._less(self.calls, service)
        while finished and (finished[0][0] < before or len(finished) > most):
            _, source, silent = finished.popleft()
            self._less(self.ended, source)
            if silent:
                self._less(self.silent, source)
        while habits and (next(iter(habits.values())).last < now - PAUSE or len(habits) > most):
            habits.popitem(last=False)

    def of(self, source: bytes, service: Service) -> tuple[float, ...]:
        """The numbers for one connection. features.py says what they are called."""
        ended, habit = self.ended[source], self.habits.get((source, service)) or Habit(0)
        return (
            self.services[source][service],
            len(self.services[source]),
            len(self.hosts[source]),
            len(self.callers[service]),
            self.calls[service],
            self.open[source, service],
            self.silent[source] / ended if ended else 0.0,
            habit.calls,
            habit.regular(),
            habit.gap,
            habit.same,
        )

    @staticmethod
    def _less(counter: Counter, key: object) -> None:
        if counter[key] <= 1:
            del counter[key]
        else:
            counter[key] -= 1


class Meter:
    """Put packets in with add(), and take the finished connections out with finished()."""

    def __init__(self) -> None:
        self.table: dict[tuple[bytes, bytes, int, int, int], Connection] = {}
        self.done: list[Connection] = []
        self.surroundings = Surroundings()
        self.now = self.next_sweep = 0.0
        self.packets = self.bytes = self.copies = self.other = self.broken = 0

    def add(self, time: float, frame: bytes, length: int) -> None:
        if time > self.now:
            self.now = time
            if time >= self.next_sweep:
                self.sweep()
        if not frame:
            return
        self.packets += 1
        self.bytes += length
        try:
            kind, at = frame[12:14], 14
            while kind in VLAN:
                kind, at = frame[at + 2 : at + 4], at + 4
            if kind == IPV4:
                first, total, fragment, protocol, source, target = _ipv4(frame, at)
                start, end = (
                    at + (first & 15) * 4,
                    at + (total or length - at),
                )  # a card that cuts big packets itself leaves 0
                if fragment & 0x1FFF:
                    self.other += 1  # a later piece of a packet has no ports
                    return
            elif kind == IPV6:
                total, protocol, source, target = _ipv6(frame, at)
                start, end = at + 40, at + 40 + total
                while protocol in (0, 43, 60):  # extra headers
                    protocol, start = frame[start], start + 8 + frame[start + 1] * 8
            else:
                self.other += 1
                return
            if protocol == TCP:
                source_port, port, offset, flags = _tcp(frame, start)
                size, flags, full = end - start - (offset >> 4) * 4, flags & 63, 1460
            elif protocol == UDP:
                source_port, port = _udp(frame, start)
                size, flags, full = end - start - 8, 0, 1472
            elif protocol == ICMP or protocol == ICMP6:
                source_port = port = 0
                size, flags, full = end - start - 8, 0, 1472
            else:
                self.other += 1
                return
        except (struct.error, IndexError):
            self.broken += 1
            return
        if size < 0:
            self.broken += 1
            return

        table = self.table
        connection = table.get((source, target, source_port, port, protocol))
        if connection is None:
            connection = table.get((target, source, port, source_port, protocol))
            if connection is not None:
                flags |= BACK
        mark = frame[at : start + 20]  # both headers, with their checksums
        if connection is not None:
            if mark == connection.mark and time - connection.marked < COPY:
                self.copies += 1
                return
            if flags & 18 == SYN and connection.over & 4:  # the same ports again, for a new connection
                self.end(connection)
                connection = None
            elif time - connection.times[0] > LONGEST or len(connection.times) >= MOST_PACKETS:
                connection = self.cut(connection, time)
        if connection is None:
            # Who called whom? The first packet says so. If its beginning was missed, the lower port is the service.
            backwards = flags & 18 == 18 or (
                not flags & SYN and (source_port < port if protocol == TCP else source_port < 1024 <= port)
            )
            if backwards:
                source, target, source_port, port = target, source, port, source_port
                flags |= BACK
            else:
                flags &= 63
            if len(table) >= MOST_CONNECTIONS:
                self.end(next(iter(table.values())))
            connection = table[source, target, source_port, port, protocol] = Connection(
                source, target, source_port, port, protocol, time
            )
            self.surroundings.start(self.now, source, (target, port, protocol))

        times, sizes, all_flags = connection.times, connection.sizes, connection.flags
        while size > full:  # some cards hand over several packets as one
            times.append(time)
            sizes.append(full)
            all_flags.append(flags & ~(FIN | PSH))
            size -= full
        times.append(time)
        sizes.append(size)
        all_flags.append(flags)
        connection.last, connection.mark, connection.marked = time, mark, time
        if flags & 5:
            connection.over |= 4 if flags & RST else (2 if flags & BACK else 1)
            if connection.over == 3:
                connection.over = 7

    def cut(self, old: Connection, time: float) -> Connection:
        """Hands out what there is of a long connection, and goes on with an empty one."""
        self.hand_out(old)
        new = Connection(old.source, old.target, old.source_port, old.port, old.protocol, time)
        new.over = old.over
        self.table[old.source, old.target, old.source_port, old.port, old.protocol] = new
        return new

    def end(self, connection: Connection) -> None:
        del self.table[
            connection.source, connection.target, connection.source_port, connection.port, connection.protocol
        ]
        self.hand_out(connection)
        sent = received = 0
        for size, flags in zip(
            connection.sizes[:30], connection.flags[:30], strict=True
        ):  # the first packets are enough to compare
            if flags & BACK:
                received += size
            else:
                sent += size
        self.surroundings.finish(
            self.now, connection.source, (connection.target, connection.port, connection.protocol), sent, received
        )

    def hand_out(self, connection: Connection) -> None:
        connection.around = self.surroundings.of(
            connection.source, (connection.target, connection.port, connection.protocol)
        )
        self.done.append(connection)

    def sweep(self) -> None:
        """Once a second: which connections are over?"""
        now = self.now
        self.next_sweep = now + 1
        self.surroundings.forget(now)
        for connection in [c for c in self.table.values() if now - c.last > (LINGER if c.over & 4 else IDLE)]:
            self.end(connection)

    def finished(self, everything: bool = False) -> list[Connection]:
        """The connections that are over by now. At the end of a recording, take everything."""
        if everything:
            for connection in list(self.table.values()):
                self.end(connection)
        done, self.done = self.done, []
        return done
