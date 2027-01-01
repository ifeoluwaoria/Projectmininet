from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, arp
import time
from collections import defaultdict

class SystemBAdaptive(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SystemBAdaptive, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        # Trust scores: IP -> score (0-100)
        self.trust = {}
        # Count destinations per source for anomaly detection (only for IP)
        self.dest_set = defaultdict(set)   # src_ip -> set of dst_ips
        # Isolated hosts
        self.isolated = set()
        self.THRESHOLD = 40
        self.PENALTY = 15          # reduce trust by this per suspicious event
        self.RECOVERY_RATE = 1     # increase trust by this per second
        self.last_update = {}      # last time we updated trust for each IP

        self.logger.info("System B: Adaptive trust engine started")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                              actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                match=match, instructions=inst,
                                idle_timeout=60, hard_timeout=120)  # flows expire
        datapath.send_msg(mod)

    def get_trust(self, ip):
        if ip not in self.trust:
            self.trust[ip] = 100
            self.last_update[ip] = time.time()
        # Gradual recovery: +1 per second up to 100
        now = time.time()
        elapsed = now - self.last_update[ip]
        self.trust[ip] = min(100, self.trust[ip] + elapsed * self.RECOVERY_RATE)
        self.last_update[ip] = now
        return self.trust[ip]

    def adjust_trust(self, ip, delta):
        self.get_trust(ip)  # ensure it exists and recovers
        self.trust[ip] = max(0, min(100, self.trust[ip] + delta))
        self.last_update[ip] = time.time()
        self.logger.info("Trust of %s = %.1f", ip, self.trust[ip])
        if self.trust[ip] < self.THRESHOLD and ip not in self.isolated:
            self.isolate(ip)
        elif self.trust[ip] >= self.THRESHOLD and ip in self.isolated:
            self.restore(ip)

    def isolate(self, ip):
        self.isolated.add(ip)
        self.logger.warning("🚨 ISOLATING %s (trust < %d)", ip, self.THRESHOLD)

    def restore(self, ip):
        self.isolated.remove(ip)
        self.dest_set[ip].clear()   # ← ADD THIS LINE
        self.logger.info("✅ RESTORED %s", ip)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if not eth:
            return

        dst = eth.dst
        src = eth.src
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        # Extract source IP (from IPv4 or ARP)
        src_ip = None
        dst_ip = None
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip:
            src_ip = ip.src
            dst_ip = ip.dst
        else:
            arp_pkt = pkt.get_protocol(arp.arp)
            if arp_pkt:
                src_ip = arp_pkt.src_ip
                dst_ip = arp_pkt.dst_ip

        # Always allow trust recovery for any packet from a known IP
        if src_ip:
            self.adjust_trust(src_ip, 0)

        # If source is isolated, drop all traffic
        if src_ip and src_ip in self.isolated:
            self.logger.debug("Dropping packet from isolated %s", src_ip)
            return

        # Only IP packets are used for anomaly detection (scanning)
        if ip:
            # Detect suspicious behavior: talking to too many unique destinations
            self.dest_set[src_ip].add(dst_ip)
            if len(self.dest_set[src_ip]) > 3:   # more than 3 different hosts
                self.logger.warning("Suspicious: %s scanned %d hosts", src_ip, len(self.dest_set[src_ip]))
                self.adjust_trust(src_ip, -self.PENALTY)
                # After penalty, if isolated, drop this packet
                if src_ip in self.isolated:
                    return

        # Normal forwarding (for IP or ARP)
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
            self.add_flow(datapath, 5, match, actions)  # lower priority than static

        self._send_packet(datapath, msg, actions)

    def _send_packet(self, datapath, msg, actions):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=msg.match['in_port'],
                                  actions=actions, data=data)
        datapath.send_msg(out) 
