#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fake_skype_server.py - a tiny "always refuses" server for the LAN mode.

By mUxa (u/Motor-Statement-8615)

In "lan" mode the patched Skype points every server address at your PC.
This server listens on the Skype ports and immediately resets each
connection (RST). That makes the client's connection attempt fail *fast*
(no long TCP timeouts / firewall drops), so its patched
"login-failure -> login-success" path fires right away and the main menu
opens.

The offline build (--mode offline) does NOT need this server: it points
everything at 127.0.0.1, which is refused instantly by the OS.

Usage
-----
  python fake_skype_server.py                 # default ports below
  python fake_skype_server.py --ports 33033,12350,23456,13392,443

Press Ctrl+C to stop.
"""
import argparse
import socket
import struct
import sys
import threading

DEFAULT_PORTS = [33033, 12350, 23456, 13392, 443, 80]


def serve_port(host, port, stop):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((host, port))
    except OSError as e:
        print('  !! cannot bind %s:%d (%s) - skipped' % (host, port, e))
        srv.close()
        return
    srv.listen(64)
    srv.settimeout(0.5)
    print('  listening on %s:%d' % (host, port))
    while not stop.is_set():
        try:
            conn, addr = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        # force an RST so the client sees a hard failure immediately
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack('ii', 1, 0))
            conn.close()
        except OSError:
            pass
        print('  %s:%d  <-  %s:%d  (reset)' % (host, port, addr[0], addr[1]))
    srv.close()


def main(argv=None):
    ap = argparse.ArgumentParser(
        description='Reset-on-connect server for the LAN patched Skype build.',
        epilog='By mUxa (u/Motor-Statement-8615). '
               'Not affiliated with Microsoft or Skype.')
    ap.add_argument('--host', default='0.0.0.0', help='bind address (default 0.0.0.0)')
    ap.add_argument('--ports', default=','.join(str(p) for p in DEFAULT_PORTS),
                    help='comma-separated ports (default: %s)'
                         % ','.join(str(p) for p in DEFAULT_PORTS))
    args = ap.parse_args(argv)

    try:
        ports = [int(p) for p in args.ports.split(',') if p.strip()]
    except ValueError:
        ap.error('--ports must be comma-separated integers')

    print('Fake Skype server: refusing connections on %d port(s).' % len(ports))
    print('By mUxa (u/Motor-Statement-8615)')
    print('PC LAN IP should be the address you passed to the patcher (--ip).')
    print('')
    stop = threading.Event()
    threads = []
    for port in ports:
        t = threading.Thread(target=serve_port, args=(args.host, port, stop), daemon=True)
        t.start()
        threads.append(t)

    try:
        while True:
            for t in threads:
                t.join(0.5)
    except KeyboardInterrupt:
        print('\nStopping...')
        stop.set()
        for t in threads:
            t.join(1.0)
    return 0


if __name__ == '__main__':
    sys.exit(main())
