import secrets
import socket
import time
from dataclasses import dataclass

from dnslib import DNSRecord, DNSLabel, DNSError, QTYPE


@dataclass
class Query:
    session: object
    name: DNSLabel
    packet: bytes
    attempts: int = 0
    deadline: float = 0


class Resolver:
    def __init__(self, address):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        self.sock.connect(address)
        self.pending = {}

    def start(self, session, host):
        number = secrets.randbelow(65536)
        if number in self.pending:
            number = next((i for i in range(65536) if i not in self.pending), None)
        if number is None:
            session.fail(4)
            return
        name = DNSLabel(tuple(s.encode('ascii') for s in host.split('.')))
        message = DNSRecord.question(name, 'A')
        message.header.id = number
        query = Query(session, name, message.pack())
        self.pending[number] = query
        self.send(query)

    def send(self, query):
        query.attempts += 1
        query.deadline = time.monotonic() + 1
        try:
            self.sock.send(query.packet)
        except OSError:
            # Повторим по таймеру, даже если UDP-сокет временно занят.
            pass

    def expire(self, now):
        for number, query in list(self.pending.items()):
            if now >= query.deadline:
                if query.attempts < 3:
                    self.send(query)
                else:
                    del self.pending[number]
                    query.session.fail(4)

    def receive(self):
        try:
            message = DNSRecord.parse(self.sock.recv(65535))
        except (OSError, DNSError, ValueError, RecursionError):
            return
        number = message.header.id
        query = self.pending.get(number)
        if not query or not message.header.qr or len(message.questions) != 1:
            return
        question = message.q
        if question.qname != query.name or question.qtype != QTYPE.A or question.qclass != 1:
            return
        del self.pending[number]
        if not message.header.rcode:
            aliases = {r.rname: r.rdata.label for r in message.rr
                       if r.rtype == QTYPE.CNAME and r.rclass == 1}
            name = query.name
            for _ in range(len(aliases)):
                if name not in aliases:
                    break
                name = aliases[name]
            for record in message.rr:
                if record.rclass == 1 and record.rtype == QTYPE.A and record.rname == name:
                    query.session.connect(str(record.rdata))
                    return
        query.session.fail(4)
