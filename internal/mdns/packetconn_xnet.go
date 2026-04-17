package mdns

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type ipv4PacketConnWrapper struct{ *ipv4.PacketConn }

func (w ipv4PacketConnWrapper) JoinGroup(ifi *net.Interface, group *net.UDPAddr) error {
	return w.PacketConn.JoinGroup(ifi, group)
}
func (w ipv4PacketConnWrapper) SetMulticastInterface(ifi *net.Interface) error {
	return w.PacketConn.SetMulticastInterface(ifi)
}
func (w ipv4PacketConnWrapper) SetMulticastLoopback(on bool) error {
	return w.PacketConn.SetMulticastLoopback(on)
}

type ipv6PacketConnWrapper struct{ *ipv6.PacketConn }

func (w ipv6PacketConnWrapper) JoinGroup(ifi *net.Interface, group *net.UDPAddr) error {
	return w.PacketConn.JoinGroup(ifi, group)
}
func (w ipv6PacketConnWrapper) SetMulticastInterface(ifi *net.Interface) error {
	return w.PacketConn.SetMulticastInterface(ifi)
}
func (w ipv6PacketConnWrapper) SetMulticastLoopback(on bool) error {
	return w.PacketConn.SetMulticastLoopback(on)
}

func ipv4PacketConn(c *net.UDPConn) ipv4Packet {
	return ipv4PacketConnWrapper{PacketConn: ipv4.NewPacketConn(c)}
}

func ipv6PacketConn(c *net.UDPConn) ipv6Packet {
	return ipv6PacketConnWrapper{PacketConn: ipv6.NewPacketConn(c)}
}

