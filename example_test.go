package tssp_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/drewlyton/tssp"
)

// Example is the flow a supervisor uses: create the node, bring it up, read the
// name it joined with, then serve the caller's own handler. Nothing here is
// tssp's policy: the handler belongs to the application, and the log line is
// the caller's decision about what to advertise.
//
// It has no Output comment on purpose, so it is compiled and not run: reaching
// a node needs a real tailnet and an auth key.
func Example() {
	node, err := tssp.New(tssp.Config{
		StateDir: "/var/lib/tssp",
		Hostname: "preview",
		AuthKey:  os.Getenv("TS_AUTHKEY"),
	})
	if err != nil {
		log.Fatal(err)
	}
	defer node.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := node.Up(ctx); err != nil {
		log.Fatal(err)
	}

	// The node exists now, so the handler can be built around the name the
	// caller is about to advertise.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from %s\n", node.DNSName())
	})

	log.Printf("serving on %s", node.DNSName())
	if err := node.Serve(ctx, handler); err != nil {
		log.Fatal(err)
	}
}

// ExampleNode_ServeTCP publishes raw TCP only, for a service that speaks
// something other than HTTP. ServeTCP needs at least one forward, and it binds
// nothing on 80 or 443.
func ExampleNode_ServeTCP() {
	node, err := tssp.New(tssp.Config{
		StateDir: "/var/lib/tssp",
		Hostname: "mydb",
		AuthKey:  os.Getenv("TS_AUTHKEY"),
		TCP:      []tssp.TCPForward{{ListenPort: 5432, Target: "127.0.0.1:5432"}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer node.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := node.Up(ctx); err != nil {
		log.Fatal(err)
	}
	if err := node.ServeTCP(ctx); err != nil {
		log.Fatal(err)
	}
}
