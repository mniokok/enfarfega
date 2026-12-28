// Command fbbclient sends one payload through a client-chosen path.
package main

import (
	"encoding/hex"
	"flag"
	"log"
	"strings"

	"github.com/mniokok/enfarfega/server/onion"
)

func main() {
	entry := flag.String("entry", "127.0.0.1:8001", "entry hop address (host:port)")
	path := flag.String("path", "", "comma-separated hop addresses, entry first")
	dhpubs := flag.String("dhpubs", "", "comma-separated 32-byte hop DH public keys, hex, entry first")
	apiKey := flag.String("apikey", "", "api key sent in the CREATE cell (billing identifier)")
	payload := flag.String("payload", "hello via fbb", "payload to send")
	flag.Parse()

	addrs := strings.Split(*path, ",")
	pubHexes := strings.Split(*dhpubs, ",")
	if len(addrs) != len(pubHexes) {
		log.Fatalf("enfarfega-send: -path and -dhpubs must have the same number of entries")
	}

	hops := make([]onion.Hop, len(addrs))
	for i := range addrs {
		pub, err := hex.DecodeString(strings.TrimSpace(pubHexes[i]))
		if err != nil {
			log.Fatalf("enfarfega-send: bad dhpub %d: %v", i, err)
		}
		next := ""
		if i < len(addrs)-1 {
			next = strings.TrimSpace(addrs[i+1])
		}
		hops[i] = onion.Hop{NextAddr: next, DHPub: pub}
	}

	if err := onion.SendClientPayload(*entry, []byte(*payload), hops, *apiKey); err != nil {
		log.Fatalf("enfarfega-send: %v", err)
	}
}
