import errno
import socket
import time
from selectors import EVENT_READ, EVENT_WRITE

from . import protocol

LIMIT = 65536
ERRORS = {errno.ENETUNREACH: 3, errno.EHOSTUNREACH: 4,
          errno.ETIMEDOUT: 4, errno.ECONNREFUSED: 5, errno.EACCES: 2}


class Endpoint:
    def __init__(self, sock):
        self.sock = sock
        sock.setblocking(False)
        self.out = bytearray()
        self.eof = False
        self.write_closed = False
        self.events = 0

    def watch(self, selector, session, read, write):
        events = (EVENT_READ if read else 0) | (EVENT_WRITE if write else 0)
        if events == self.events:
            return
        if not events:
            selector.unregister(self.sock)
        elif self.events:
            selector.modify(self.sock, events, session)
        else:
            selector.register(self.sock, events, session)
        self.events = events

    def flush(self):
        try:
            sent = self.sock.send(self.out)
            del self.out[:sent]
        except BlockingIOError:
            pass


class Session:
    def __init__(self, server, sock):
        self.server = server
        self.client = Endpoint(sock)
        self.remote = None
        self.data = bytearray()
        self.state = 'greeting'
        self.deadline = time.monotonic() + 15
        self.update()

    def close(self):
        self.state = 'closed'
        self.server.sessions.discard(self)
        for side in (self.client, self.remote):
            if side:
                side.watch(self.server.selector, self, False, False)
                side.sock.close()

    def fail(self, code):
        self.client.out.extend(protocol.reply(code))
        self.state = 'closing'
        self.deadline = time.monotonic() + 5
        self.update()

    def parse(self):
        if self.state == 'greeting':
            accepted = protocol.greeting(self.data)
            if accepted is None:
                return
            self.client.out.extend(b'\x05\x00' if accepted else b'\x05\xff')
            self.state = 'request' if accepted else 'closing'
        if self.state == 'request':
            result = protocol.request(self.data)
            if result is None:
                return
            code, kind, address = result
            if code:
                self.fail(code)
                return
            host, self.port = address
            if kind == 3:
                self.state = 'dns'
                self.deadline = None
                self.server.resolver.start(self, host)
            else:
                self.connect(host)

    def connect(self, ip):
        self.state = 'connecting'
        self.deadline = time.monotonic() + 10
        try:
            self.remote = Endpoint(socket.socket())
            error = self.remote.sock.connect_ex((ip, self.port))
        except OSError as exc:
            error = exc.errno
        if error not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
            self.fail(ERRORS.get(error, 1))
        else:
            self.update()

    def connected(self):
        sock = self.remote.sock
        error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if error:
            self.fail(ERRORS.get(error, 1))
            return
        self.client.out.extend(protocol.reply(0, sock.getsockname()))
        # После CONNECT в том же чтении могли прийти первые данные.
        self.remote.out = self.data
        self.data = bytearray()
        self.state = 'relay'
        self.deadline = None

    def handle(self, sock, events):
        if self.state == 'closed':
            return
        side = self.client if sock is self.client.sock else self.remote
        other = self.remote if side is self.client else self.client
        try:
            if events & EVENT_WRITE:
                if side is self.remote and self.state == 'connecting':
                    self.connected()
                elif side.out:
                    side.flush()
            if events & EVENT_READ:
                target = other.out if self.state == 'relay' else self.data
                chunk = sock.recv(LIMIT - len(target))
                if chunk:
                    target.extend(chunk)
                    if self.state != 'relay':
                        self.parse()
                elif self.state == 'relay':
                    side.eof = True
                else:
                    self.close()
                    return
        except BlockingIOError:
            pass
        except OSError:
            self.close()
            return
        self.update()

    def update(self):
        selector = self.server.selector
        if self.state == 'relay':
            for side, other in ((self.client, self.remote), (self.remote, self.client)):
                # FIN передаём только после отправки всех накопленных байтов.
                if other.eof and not side.out and not side.write_closed:
                    try:
                        side.sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        self.close()
                        return
                    side.write_closed = True
                side.watch(selector, self, not side.eof and len(other.out) < LIMIT, side.out)
            if self.client.write_closed and self.remote.write_closed:
                self.close()
        elif self.state == 'closing' and not self.client.out:
            self.close()
        else:
            self.client.watch(selector, self, self.state in ('greeting', 'request'), self.client.out)
            if self.remote:
                self.remote.watch(selector, self, False, self.state == 'connecting')
