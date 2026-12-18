import selectors
import socket
import time

from .resolver import Resolver
from .session import Session


class Server:
    def __init__(self, port, dns):
        self.selector = selectors.DefaultSelector()
        self.sessions = set()
        self.resolver = Resolver(dns)
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.setblocking(False)
        self.listener.bind(('127.0.0.1', port))
        self.listener.listen()
        self.selector.register(self.listener, selectors.EVENT_READ)
        self.selector.register(self.resolver.sock, selectors.EVENT_READ)

    def run(self):
        try:
            while True:
                deadlines = [s.deadline for s in self.sessions if s.deadline is not None]
                deadlines.extend(q.deadline for q in self.resolver.pending.values())
                timeout = max(0, min(deadlines) - time.monotonic()) if deadlines else None
                for key, events in self.selector.select(timeout):
                    if key.fileobj is self.listener:
                        try:
                            client, _ = self.listener.accept()
                        except (BlockingIOError, ConnectionAbortedError):
                            continue
                        self.sessions.add(Session(self, client))
                    elif key.fileobj is self.resolver.sock:
                        self.resolver.receive()
                    else:
                        key.data.handle(key.fileobj, events)

                now = time.monotonic()
                self.resolver.expire(now)
                for session in list(self.sessions):
                    if session.deadline is not None and now >= session.deadline:
                        if session.state == 'connecting':
                            session.fail(4)
                        else:
                            session.close()
        finally:
            for session in list(self.sessions):
                session.close()
            self.listener.close()
            self.resolver.sock.close()
            self.selector.close()
