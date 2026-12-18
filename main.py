import argparse
from ipaddress import IPv4Address

from proxy.server import Server


def port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError('Порт должен быть от 1 до 65535')
    return number


def resolver_address(value):
    if value:
        ip, number = value.split(':')
        return str(IPv4Address(ip)), port(number)
    with open('/etc/resolv.conf') as config:
        for line in config:
            fields = line.split()
            if len(fields) >= 2 and fields[0] == 'nameserver' and ':' not in fields[1]:
                return str(IPv4Address(fields[1])), 53
    raise ValueError('Укажите DNS в формате IPv4:порт')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Учебный прокси SOCKS5')
    parser.add_argument('port', type=port)
    parser.add_argument('dns', nargs='?', metavar='IPv4:port')
    args = parser.parse_args()
    try:
        Server(args.port, resolver_address(args.dns)).run()
    except (ValueError, OSError) as error:
        parser.error(str(error))
    except KeyboardInterrupt:
        pass
