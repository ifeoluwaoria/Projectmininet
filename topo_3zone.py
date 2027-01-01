
#!/usr/bin/env python3

"""
Three‑Zone Topology for ZTA Dissertation
- Zone A (Corporate):  10.0.1.0/16 (h1, h2)
- Zone B (DMZ):        10.0.2.0/16 (h3, h4)
- Zone C (Production): 10.0.3.0/16 (h5, h6)
Switches are connected in a line: s1 -- s2 -- s3
"""
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.node import RemoteController

class ThreeZoneTopo(Topo):
    def build(self):
        # Switches
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')

        # Hosts
        h1 = self.addHost('h1', ip='10.0.1.1/16')
        h2 = self.addHost('h2', ip='10.0.1.2/16')
        h3 = self.addHost('h3', ip='10.0.2.1/16')
        h4 = self.addHost('h4', ip='10.0.2.2/16')
        h5 = self.addHost('h5', ip='10.0.3.1/16')
        h6 = self.addHost('h6', ip='10.0.3.2/16')

        # Links: hosts to switches
        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s2)
        self.addLink(h4, s2)
        self.addLink(h5, s3)
        self.addLink(h6, s3)

        # Inter‑switch links
        self.addLink(s1, s2)
        self.addLink(s2, s3)

def run():
    setLogLevel('info')
    topo = ThreeZoneTopo()
    c1 = RemoteController('c1', ip='127.0.0.1', port=6653)
    net = Mininet(topo=topo, controller=c1)
    net.start()
    CLI(net)   # Drop into interactive CLI for manual testing
    net.stop()

if __name__ == '__main__':
    run()
