// Command enfarfega-tunnel-client runs a VPN tunnel: a local TUN device
// bridged to an enfarfega circuit. All traffic routed to the TUN leaves
// through the tunnel and out the exit node.
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"

	"github.com/mniokok/enfarfega/server/onion"
)

func main() {
	entry := flag.String("entry", "127.0.0.1:9201", "entry node address")
	exitPub := flag.String("exitpub", "", "32-byte exit static DH public key, hex")
	apiKey := flag.String("apikey", "", "api key (billing identifier, accepted-not-logged)")
	tunName := flag.String("tun", "enf-client", "local TUN interface name")
	tunCIDR := flag.String("tun-cidr", "10.100.0.2/24", "local TUN address")
	routes := flag.String("routes", "", "comma-separated CIDRs routed through the tunnel (in addition to the default route)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	pub, err := hex.DecodeString(*exitPub)
	if err != nil {
		log.Fatalf("enfarfega-tunnel-client: bad exitpub: %v", err)
	}
	circuit, err := onion.DialTunnel(*entry, pub, *apiKey)
	if err != nil {
		log.Fatalf("enfarfega-tunnel-client: dial: %v", err)
	}
	client, err := onion.NewTunnelClient(*tunName, circuit)
	if err != nil {
		log.Fatalf("enfarfega-tunnel-client: tun: %v", err)
	}
	defer client.Close()

	if err := onion.TunAddr(*tunName, *tunCIDR); err != nil {
		log.Fatalf("enfarfega-tunnel-client: configure tun: %v", err)
	}
	if err := exec.Command("ip", "route", "add", "default", "dev", *tunName).Run(); err != nil {
		// A default route may already exist (e.g. another VPN). Not fatal: the
		// operator can add specific routes instead.
		log.Printf("enfarfega: default route not set (%v); use -routes for specific CIDRs", err)
	}
	for _, r := range strings.Split(*routes, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if err := exec.Command("ip", "route", "add", r, "dev", *tunName).Run(); err != nil {
			log.Printf("enfarfega: route %s: %v", r, err)
		}
	}
	log.Printf("enfarfega: tunnel up on %s via %s", *tunName, *entry)

	if err := client.Run(ctx); err != nil {
		log.Fatalf("enfarfega-tunnel-client: %v", err)
	}
}
