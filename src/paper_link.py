"""Point-to-point TCP over two private, unnamed Linux network namespaces.

Requires Python 3.12+ and privileges for unshare, veth and tc. Only the
driver thread changes network namespaces, and only during setup. The kernel
releases the namespaces and veth devices when the last sockets/fds close.
"""
from contextlib import ExitStack, contextmanager
import json
import os
import socket
import subprocess
import sys
from time import perf_counter_ns as now
from statistics import median
from threading import Thread


def cmd(*args):
    return subprocess.check_output(list(args), text=True).strip()


def receive(sock, size):
    data = bytearray(size)
    view = memoryview(data)
    pos = 0
    while pos < size:
        n = sock.recv_into(view[pos:])
        if not n:
            raise EOFError('TCP stream ended')
        pos += n
    return bytes(data)


def new_net():
    os.unshare(os.CLONE_NEWNET)


@contextmanager
def inside(ns):
    old = os.open('/proc/thread-self/ns/net', os.O_RDONLY)
    try:
        if ns is None:
            new_net()
        else:
            os.setns(ns, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(old, os.CLONE_NEWNET)
        os.close(old)


def endpoint(name, addr, rate, rtt):
    cmd('ip', 'addr', 'add', addr + '/30', 'dev', name)
    cmd('ip', 'link', 'set', name, 'mtu', '1500', 'up')
    cmd('ethtool', '-K', name, 'tso', 'off', 'gso', 'off', 'gro', 'off')
    cmd('tc', 'qdisc', 'add', 'dev', name, 'root', 'netem', 'limit', '10000',
        'delay', f'{rtt//2}ms', 'rate', f'{rate}mbit')


def snapshot(name):
    return json.loads(cmd('tc', '-j', '-s', 'qdisc', 'show', 'dev', name))[0]


class Link(ExitStack):
    def __init__(self, profile):
        super().__init__()
        self.profile = down, up, rtt = profile
        # Use only our own new network namespaces. No host route or qdisc is touched.
        with ExitStack() as guard:
            guard.callback(self.close)
            with inside(None):
                self.left = self.hold_net('thread-self')
                with subprocess.Popen([sys.executable, '-c', 'import sys; sys.stdin.read()'],
                                      preexec_fn=new_net, stdin=subprocess.PIPE) as waiter:
                    self.right = self.hold_net(waiter.pid)
                    cmd('ip', 'link', 'add', 'otA', 'type', 'veth',
                        'peer', 'name', 'otB', 'netns', str(waiter.pid))
                endpoint('otA', '192.0.2.1', down, rtt)
            with inside(self.right):
                endpoint('otB', '192.0.2.2', up, rtt)
                self.listener = self.enter_context(self.sock())
                self.listener.bind(('192.0.2.2', 0))
                self.listener.listen(1)
            guard.pop_all()

    def hold_net(self, pid):
        fd = os.open(f'/proc/{pid}/ns/net', os.O_RDONLY)
        self.callback(os.close, fd)
        return fd

    @staticmethod
    def sock():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(15)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1048576)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
        return s

    @contextmanager
    def batch(self):
        # Fresh TCP per trial. No congestion window carries over between methods.
        with inside(self.left):
            client = self.sock()
        with client:
            client.connect(self.listener.getsockname())
            with self.listener.accept()[0] as peer:
                peer.settimeout(15)
                peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.ends = client, peer
                self.spans = []
                yield self

    def __call__(self, i, msg):
        data,_=self.exchange(i,msg,None)
        return data

    def exchange(self,i,msg,prepare):
        """Run local work after queuing a message, before reading it.

        No extra workers or simulated delays. For these calls the span is the
        full exchange including preparation, not a transport-only interval.
        """
        assert i == 1+len(self.spans) and msg
        a,b = self.ends
        if i == 2:
            a,b = b,a
        start = now()
        a.sendall(msg)
        prepared=prepare() if prepare is not None else None
        data = receive(b, len(msg))
        self.spans.append(now()-start)
        return data,prepared

    def stats(self):
        with inside(self.left):
            left = snapshot('otA')
        with inside(self.right):
            right = snapshot('otB')
        return dict(down=left, up=right)

    def calibrate(self):
        with self.batch():
            a,b = self.ends
            delays = []
            for i in range(10):
                start = now()
                a.sendall(b'x')
                b.sendall(receive(b, 1))
                assert receive(a, 1) == b'x'
                delays.append(now()-start)
        rates = []
        for reverse, rate in enumerate(self.profile[:2]):
            with self.batch():
                a,b = self.ends[::(-1 if reverse else 1)]
                # Ignore stream startup. Measure delivery of a known suffix.
                size = max(65536, rate * 31250)
                warm = max(65536, rate * 12500)
                payload = bytes(warm+size)
                writer = Thread(target=a.sendall, args=(payload,))
                writer.start()
                receive(b, warm)
                start = now()
                receive(b, size)
                elapsed = now()-start
                writer.join()
                rates.append(round(8000*size/elapsed, 4))
        return dict(down=self.profile[0], up=self.profile[1], rtt=self.profile[2],
                    echo_ms=round(median(delays)/1e6, 5), down_Mbps=rates[0],
                    up_Mbps=rates[1], samples_ns=' '.join(map(str,delays)))
