package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/Arnab-cloud/shelly-server/serverRegistry"
)

func main() {
	port := flag.String("port", "8080", "Port to run the central server on")
	authToken := flag.String("token", "super-secret-admin-token", "Pre-shared security token")
	flag.Parse()

	registry := &serverRegistry.ServerRegistry{
		Hosts: make(map[string]*serverRegistry.HostSession),
		Token: *authToken,
	}

	// 1. Endpoint for the Windows Host Daemon to connect to
	http.HandleFunc("/register-host", registry.HandleHostRegistration)

	// 2. Endpoint for your remote CLI Client/Browser to connect to
	http.HandleFunc("/connect-client", registry.HandleClientConnection)

	log.Printf("[INFO] Central Coordination Server running on port :%s", *port)
	if err := http.ListenAndServe(":"+*port, nil); err != nil {
		log.Fatalf("[CRITICAL] Server failed to start: %v", err)
	}
}
