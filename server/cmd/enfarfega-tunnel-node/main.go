// Command enfarfega-tunnel-node runs one enfarfega tunnel node (relay or exit).
package main

import (
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"flag"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"time"

	"github.com/mniokok/enfarfega/payments"
	"github.com/mniokok/enfarfega/server/onion"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9201", "address to listen on")
	next := flag.String("next", "", "next hop address; empty = exit node")
	exit := flag.Bool("exit", false, "mark as exit node")
	dhpriv := flag.String("dhpriv", "", "32-byte static DH private key seed, hex (exit opens circuit keys with it)")
	tunName := flag.String("tun", "enf-exit", "exit TUN interface name")
	tunCIDR := flag.String("tun-cidr", "10.200.0.1/24", "exit TUN address")
	tunSubnet := flag.String("tun-subnet", "10.100.0.0/24", "client tunnel subnet routed back to the exit TUN")
	paymentsRPC := flag.String("payments-rpc", "", "Monero wallet daemon RPC URL; enables payment gating of circuits")
	payConfirmations := flag.Int("pay-confirmations", 10, "confirmations required before a payment grants service")
	broadcast := flag.String("broadcast", "", "comma-separated peer addresses to send constant-rate cover traffic to (hides which node is the exit)")
	broadcastEvery := flag.Duration("broadcast-every", time.Second, "rate of broadcast cover traffic")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cfg := onion.TunnelNodeConfig{
		ListenAddr: *listen,
		NextAddr:   *next,
		Logger:     log.Default(),
	}

	if *exit || *next == "" {
		priv, err := hex.DecodeString(*dhpriv)
		if err != nil {
			log.Fatalf("enfarfega-tunnel-node: bad dhpriv: %v", err)
		}
		dh, err := ecdh.X25519().NewPrivateKey(priv)
		if err != nil {
			log.Fatalf("enfarfega-tunnel-node: bad dhpriv: %v", err)
		}
		cfg.ExitPriv = priv
		cfg.ExitPub = dh.PublicKey().Bytes()

		router, err := onion.NewTunExitRouter(*tunName)
		if err != nil {
			log.Fatalf("enfarfega-tunnel-node: tun %s: %v", *tunName, err)
		}
		if err := onion.TunAddr(*tunName, *tunCIDR); err != nil {
			log.Fatalf("enfarfega-tunnel-node: configure tun: %v", err)
		}
		if err := enableForwarding(); err != nil {
			log.Printf("enfarfega-tunnel-node: ip_forward: %v (continuing)", err)
		}
		iface := defaultIface()
		if err := masquerade(iface); err != nil {
			log.Printf("enfarfega-tunnel-node: nat on %s: %v (continuing)", iface, err)
		}
		if err := routeSubnet(*tunName, *tunSubnet); err != nil {
			log.Printf("enfarfega-tunnel-node: route %s: %v (continuing)", *tunSubnet, err)
		}
		cfg.ExitRouter = router
	}

	if *paymentsRPC != "" {
		ledger := payments.NewLedger(&payments.MoneroVerifier{
			RPCURL:        *paymentsRPC,
			Confirmations: *payConfirmations,
		}, 5*time.Minute)
		cfg.PaymentChecker = func(apiKey string) bool {
			active, err := ledger.Active(ctx, apiKey)
			return err == nil && active
		}
		log.Printf("enfarfega-tunnel-node: payment gating enabled (%s, %d confirmations)",
			*paymentsRPC, *payConfirmations)
	}

	if *broadcast != "" {
		var peers []string
		for _, p := range strings.Split(*broadcast, ",") {
			if p = strings.TrimSpace(p); p != "" {
				peers = append(peers, p)
			}
		}
		cfg.BroadcastPeers = peers
		cfg.BroadcastEvery = *broadcastEvery
		log.Printf("enfarfega-tunnel-node: broadcast cover to %d peers every %s", len(peers), *broadcastEvery)
	}

	if err := onion.RunTunnelNode(ctx, cfg); err != nil {
		log.Fatalf("enfarfega-tunnel-node: %v", err)
	}
}

func enableForwarding() error {
	return exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run()
}

func defaultIface() string {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return "eth0"
	}
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "dev" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return "eth0"
}

func masquerade(iface string) error {
	return exec.Command("iptables", "-t", "nat", "-A", "POSTROUTING", "-o", iface, "-j", "MASQUERADE").Run()
}

func routeSubnet(tunName, subnet string) error {
	return exec.Command("ip", "route", "add", subnet, "dev", tunName).Run()
}
