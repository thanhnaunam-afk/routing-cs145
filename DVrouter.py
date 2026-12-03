####################################################
# DVrouter.py
# Name: Ngo Xuan Thanh
# HUID: 24020651
#####################################################

import json

from packet import Packet
from router import Router

INF = 64  # anything >= this is treated as unreachable


class DVrouter(Router):
    """Distance vector routing (Bellman-Ford) with poisoned reverse."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0

        self.neighbors = {}  # port -> (neighbor addr, link cost)
        self.nb_vectors = {}  # neighbor addr -> last DV received from it
        self.dv = {self.addr: 0}  # my distance vector: dst -> cost
        self.fwd = {}  # forwarding table: dst -> port

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out = self.fwd.get(packet.dst_addr)
            if out is not None:
                self.send(out, packet)
            return

        # routing packet = DV from a neighbor
        try:
            vec = json.loads(packet.content)
        except (TypeError, ValueError):
            return
        src = packet.src_addr
        if self.nb_vectors.get(src) == vec:
            return
        self.nb_vectors[src] = vec
        if self.recompute():
            self.broadcast()

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.neighbors[port] = (endpoint, cost)
        self.recompute()
        # always send so the new neighbor gets our vector right away
        self.broadcast()

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port not in self.neighbors:
            return
        nb, _ = self.neighbors.pop(port)
        still_linked = any(a == nb for a, _ in self.neighbors.values())
        if not still_linked:
            self.nb_vectors.pop(nb, None)
        if self.recompute():
            self.broadcast()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self.broadcast()

    def recompute(self):
        """Rebuild dv and fwd from neighbor vectors. Returns True if dv changed."""
        dv = {self.addr: 0}
        fwd = {}
        for port, (nb, cost) in self.neighbors.items():
            if cost < dv.get(nb, INF):
                dv[nb] = cost
                fwd[nb] = port
            for dst, d in self.nb_vectors.get(nb, {}).items():
                if dst == self.addr:
                    continue
                total = cost + d
                if total < dv.get(dst, INF):
                    dv[dst] = total
                    fwd[dst] = port
        changed = dv != self.dv
        self.dv = dv
        self.fwd = fwd
        return changed

    def broadcast(self):
        for port, (nb, _) in self.neighbors.items():
            # poisoned reverse: routes going through this neighbor are INF for it
            vec = {}
            for dst, d in self.dv.items():
                vec[dst] = INF if self.fwd.get(dst) == port else d
            pkt = Packet(Packet.ROUTING, self.addr, nb, json.dumps(vec))
            self.send(port, pkt)

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        rows = ", ".join(f"{d}:{c}(p{self.fwd.get(d)})" for d, c in sorted(self.dv.items()))
        return f"DVrouter(addr={self.addr}, dv={{{rows}}})"
