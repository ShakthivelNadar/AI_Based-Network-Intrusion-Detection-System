import threading
import time
from scapy.all import sniff, IP, TCP, UDP, ICMP

class LiveNetworkSniffer:
    def __init__(self, interface="eth0", callback=None):
        self.interface = interface
        self.callback = callback
        self.is_sniffing = False
        self.sniff_thread = None

    def start(self):
        if not self.is_sniffing:
            self.is_sniffing = True
            self.sniff_thread = threading.Thread(target=self._sniff_loop, daemon=True)
            self.sniff_thread.start()

    def stop(self):
        self.is_sniffing = False

    def _sniff_loop(self):
        try:
            # Enable promiscuous mode to capture network traffic
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                stop_filter=lambda p: not self.is_sniffing,
                store=0,
                promisc=True
            )
        except Exception as e:
            print(f"[!] Sniffer Exception on {self.interface}: {e}")

    def _process_packet(self, packet):
        if not self.is_sniffing:
            return

        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            proto_num = packet[IP].proto
            byte_count = len(packet)

            # Resolve protocol name and transport ports
            if TCP in packet:
                protocol = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            elif UDP in packet:
                protocol = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
            elif ICMP in packet:
                protocol = "ICMP"
                src_port = 0
                dst_port = 0
            else:
                protocol = str(proto_num)
                src_port = 0
                dst_port = 0

            pkt_data = {
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'protocol': protocol,
                'byte_count': byte_count,
                'flow_duration': float(time.time()),
                'pkt_count': 1
            }

            if self.callback:
                self.callback(pkt_data)