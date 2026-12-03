####################################################
# LSrouter.py
# Name: Ngo Xuan Thanh
# HUID: 24020651
#####################################################

import heapq
import json

from packet import Packet
from router import Router


class LSrouter(Router):
    """Link state routing: flood LSAs, run Dijkstra on the full graph."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0

        self.neighbors = {}  # port -> (neighbor addr, link cost)
        self.seq = 0
        # link state database: router addr -> (seq, {neighbor: cost})
        self.lsdb = {self.addr: (0, {})}
        self.fwd = {}  # dst -> port

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out = self.fwd.get(packet.dst_addr)
            if out is not None:
                self.send(out, packet)
            return

        try:
            lsa = json.loads(packet.content)
            origin, seq, links = lsa["origin"], lsa["seq"], lsa["links"]
        except (TypeError, ValueError, KeyError):
            return
        if origin == self.addr:
            return
        old = self.lsdb.get(origin)
        if old is not None and old[0] >= seq:
            return  # already have this one (or newer)

        self.lsdb[origin] = (seq, links)
        self.run_dijkstra()
        # pass it on to everyone except where it came from
        for p, (nb, _) in self.neighbors.items():
            if p != port:
                self.send(p, Packet(Packet.ROUTING, self.addr, nb, packet.content))

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.neighbors[port] = (endpoint, cost)
        self.update_own_lsa()
        # new neighbor may know nothing yet -> give it the whole database
        for origin, (seq, links) in self.lsdb.items():
            if origin != self.addr:
                self.send(port, self.make_lsa_packet(endpoint, origin, seq, links))

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port not in self.neighbors:
            return
        del self.neighbors[port]
        self.update_own_lsa()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self.flood_own()

    def update_own_lsa(self):
        links = {}
        for nb, cost in self.neighbors.values():
            if nb not in links or cost < links[nb]:
                links[nb] = cost
        self.seq += 1
        self.lsdb[self.addr] = (self.seq, links)
        self.run_dijkstra()
        self.flood_own()

    def flood_own(self):
        seq, links = self.lsdb[self.addr]
        for port, (nb, _) in self.neighbors.items():
            self.send(port, self.make_lsa_packet(nb, self.addr, seq, links))

    def make_lsa_packet(self, dst, origin, seq, links):
        content = json.dumps({"origin": origin, "seq": seq, "links": links})
        return Packet(Packet.ROUTING, self.addr, dst, content)

    def run_dijkstra(self):
        # first hop port for each directly connected neighbor (cheapest link)
        first = {}
        for port, (nb, cost) in self.neighbors.items():
            if nb not in first or cost < self.neighbors[first[nb]][1]:
                first[nb] = port

        dist = {self.addr: 0}
        hop = {}
        pq = [(0, self.addr)]
        done = set()
        while pq:
            d, u = heapq.heappop(pq)
            if u in done:
                continue
            done.add(u)
            if u not in self.lsdb:
                continue  # client or router we have no LSA for -> leaf
            for v, c in self.lsdb[u][1].items():
                nd = d + c
                if v not in dist or nd < dist[v]:
                    dist[v] = nd
                    hop[v] = first[v] if u == self.addr else hop[u]
                    heapq.heappush(pq, (nd, v))

        self.fwd = {dst: p for dst, p in hop.items() if dst != self.addr}

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        return f"LSrouter(addr={self.addr}, seq={self.seq}, fwd={self.fwd})"
