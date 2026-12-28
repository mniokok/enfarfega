package onion

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

// tunIfr mirrors the kernel struct ifreq used for TUNSETIFF.
type tunIfr struct {
	Name    [16]byte
	Flags   uint16
	QueueID uint16
}

const (
	tunSetIFF    = 0x400454ca // TUNSETIFF = _IOW('T', 202, int)
	iffTUN       = 0x0001     // create an unnumbered (IP) device
	iffNoPI      = 0x1000     // no packet-info header: raw IP in/out
	tunMaxPacket = 1500
)

// tunDev is a TUN device file descriptor. It deliberately bypasses Go's
// os.File / runtime netpoller: /dev/net/tun is not epoll-able until a TUN
// interface is attached, and Go registers the fd for polling before that
// ioctl, so os.File.Read would return poll.ErrNotPollable forever. Raw
// blocking syscall.Read/Write on the fd avoids the poller entirely.
//
// Trade-off: a blocked syscall.Read pins an OS thread until a packet arrives.
// That is fine for the MVP (one circuit); a production exit serving many
// circuits should use a real poller or per-circuit TUN devices.
type tunDev struct {
	fd   int
	name string
}

// openTun opens /dev/net/tun and attaches a TUN interface named `name`.
// IFF_NO_PI means reads/writes are raw IP packets (no extra header).
func openTun(name string) (*tunDev, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	var ifr tunIfr
	copy(ifr.Name[:], name)
	ifr.Flags = iffTUN | iffNoPI
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIFF, uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		syscall.Close(fd)
		return nil, errno
	}
	return &tunDev{fd: fd, name: name}, nil
}

// ReadPacket blocks until one IP packet arrives and copies it into buf.
func (t *tunDev) ReadPacket(buf []byte) (int, error) {
	return syscall.Read(t.fd, buf)
}

// WritePacket hands one raw IP packet to the kernel via the TUN.
func (t *tunDev) WritePacket(pkt []byte) (int, error) {
	return syscall.Write(t.fd, pkt)
}

// Close releases the TUN device descriptor.
func (t *tunDev) Close() error {
	return syscall.Close(t.fd)
}

// TunExitRouter bridges a tunnel circuit with the internet through a TUN
// device. The caller must configure the TUN (address, link up) and enable IP
// forwarding + NAT so the kernel routes packets out the default interface.
type TunExitRouter struct {
	tun *tunDev
}

// NewTunExitRouter creates the TUN device used by the exit node.
func NewTunExitRouter(name string) (*TunExitRouter, error) {
	tun, err := openTun(name)
	if err != nil {
		return nil, err
	}
	return &TunExitRouter{tun: tun}, nil
}

// Deliver writes an IP packet from the tunnel into the TUN (kernel routes it).
func (r *TunExitRouter) Deliver(pkt []byte) error {
	_, err := r.tun.WritePacket(pkt)
	return err
}

// Fetch reads an IP packet from the TUN (a response from the internet).
func (r *TunExitRouter) Fetch() ([]byte, error) {
	buf := make([]byte, tunMaxPacket)
	n, err := r.tun.ReadPacket(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// Close releases the TUN.
func (r *TunExitRouter) Close() error { return r.tun.Close() }

// TunnelClient bridges a local TUN device with a TunnelCircuit: IP packets read
// from the TUN are sent through the circuit, and packets received from the
// circuit are written to the TUN. The caller configures the TUN (address +
// default route) before running.
type TunnelClient struct {
	tun     *tunDev
	circuit *TunnelCircuit
}

// NewTunnelClient wraps a TUN device and a circuit into a client.
func NewTunnelClient(tunName string, circuit *TunnelCircuit) (*TunnelClient, error) {
	tun, err := openTun(tunName)
	if err != nil {
		return nil, err
	}
	return &TunnelClient{tun: tun, circuit: circuit}, nil
}

// Run bridges the TUN and the circuit until the context is cancelled or one
// side errors. It returns the first error encountered (nil on clean cancel).
func (c *TunnelClient) Run(ctx context.Context) error {
	errCh := make(chan error, 2)
	go func() {
		buf := make([]byte, tunMaxPacket)
		for {
			n, err := c.tun.ReadPacket(buf)
			if err != nil {
				errCh <- fmt.Errorf("tun read: %w", err)
				return
			}
			if err := c.circuit.Send(buf[:n]); err != nil {
				errCh <- fmt.Errorf("circuit send: %w", err)
				return
			}
		}
	}()
	go func() {
		for {
			pkt, err := c.circuit.Recv()
			if err != nil {
				errCh <- fmt.Errorf("circuit recv: %w", err)
				return
			}
			if _, err := c.tun.WritePacket(pkt); err != nil {
				errCh <- fmt.Errorf("tun write: %w", err)
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

// Close releases the TUN and the circuit.
func (c *TunnelClient) Close() error {
	c.tun.Close()
	return c.circuit.Close()
}

// TunAddr configures a TUN interface with a CIDR address and brings it up.
// It shells out to `ip` (busybox ip is present in the minimal VM; on the dev
// host iproute2 is available).
func TunAddr(tunName, cidr string) error {
	if err := exec.Command("ip", "addr", "add", cidr, "dev", tunName).Run(); err != nil {
		return err
	}
	return exec.Command("ip", "link", "set", tunName, "up").Run()
}
