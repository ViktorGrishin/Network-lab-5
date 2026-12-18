import socket
import struct


def greeting(data):
    if len(data) < 2 or len(data) < 2 + data[1]:
        return None
    end = 2 + data[1]
    accepted = data[0] == 5 and 0 in data[2:end]
    del data[:end]
    return accepted


def request(data):
    if len(data) < 4:
        return None
    version, command, reserved, kind = data[:4]
    if version != 5 or reserved != 0:
        return 1, None, None
    if command != 1:
        return 7, None, None
    if kind == 1:
        end = 8
    elif kind == 3:
        if len(data) < 5:
            return None
        end = 5 + data[4]
    else:
        return 8, None, None
    if len(data) < end + 2:
        return None

    if kind == 1:
        host = socket.inet_ntoa(data[4:end])
    else:
        try:
            host = data[5:end].decode('ascii').removesuffix('.')
        except UnicodeDecodeError:
            return 4, None, None
        if len(host) > 253 or any(not 1 <= len(s) <= 63 for s in host.split('.')):
            return 4, None, None
    port = int.from_bytes(data[end:end + 2], 'big')
    del data[:end + 2]
    return 0, kind, (host, port)


def reply(code, address=('0.0.0.0', 0)):
    ip, port = address
    return struct.pack('!BBBB4sH', 5, code, 0, 1, socket.inet_aton(ip), port)
