// Command enfarfega-cli sends one payload through the configured path.
package main

import (
	"flag"
	"log"

	"github.com/mniokok/enfarfega/client/internal/config"
	"github.com/mniokok/enfarfega/server/onion"
)

func main() {
	configPath := flag.String("config", "config.json", "path to the JSON config file")
	payload := flag.String("payload", "", "payload to send")
	flag.Parse()

	if *payload == "" {
		flag.Usage()
		return
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("enfarfega-cli: %v", err)
	}
	hopCfgs, err := cfg.SelectPath()
	if err != nil {
		log.Fatalf("enfarfega-cli: %v", err)
	}
	hops, err := config.Hops(hopCfgs)
	if err != nil {
		log.Fatalf("enfarfega-cli: %v", err)
	}
	entry := hopCfgs[0].Address
	if err := onion.SendClientPayload(entry, []byte(*payload), hops, cfg.APIKey); err != nil {
		log.Fatalf("enfarfega-cli: %v", err)
	}
}
