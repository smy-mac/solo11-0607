import argparse
import json
import sys

from .protocol import PipeStream, REQUEST, exchange, request, strict_json
from .server import serve
from .store import DISK


def main():
    parser = argparse.ArgumentParser(description='Durable Patricia prefix index')
    commands = parser.add_subparsers(dest='command', required=True)
    daemon = commands.add_parser('serve')
    daemon.add_argument('--data-dir', required=True)
    daemon.add_argument('--port', type=int, default=0)
    daemon.add_argument('--accept-fd', type=int, help=argparse.SUPPRESS)
    daemon.add_argument('--budget', type=int, default=DISK)
    client = commands.add_parser('request')
    target = client.add_mutually_exclusive_group(required=True)
    target.add_argument('--port', type=int)
    target.add_argument('--stream-fds', type=int, nargs=2, help=argparse.SUPPRESS)
    client.add_argument('--input', required=True)
    args = parser.parse_args()
    if args.port is not None and not 0 <= args.port <= 65535:
        parser.error('port must be between 0 and 65535')
    if args.command == 'serve':
        if not 16384 <= args.budget <= DISK:
            parser.error('budget must be between 16384 and 268435456')
        return serve(args)
    try:
        with open(args.input, 'rb') as file:
            raw = file.read(REQUEST + 1)
        if len(raw) > REQUEST:
            raise ValueError('request too large')
        obj = strict_json(raw)
    except (OSError, ValueError, RecursionError) as exc:
        print(json.dumps({'ok': False, 'error': 'invalid_input', 'detail': str(exc)}))
        return 2
    try:
        if args.stream_fds is None:
            reply = request(args.port, obj)
        else:
            with PipeStream(*args.stream_fds) as stream:
                reply = exchange(stream, obj)
    except (OSError, EOFError, ValueError, RecursionError) as exc:
        print(json.dumps({'ok': False, 'error': 'result_unknown', 'detail': str(exc)}))
        return 3
    print(json.dumps(reply))
    return 0 if reply.get('ok') else 1


if __name__ == '__main__':
    sys.exit(main())
