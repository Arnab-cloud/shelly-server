package main

import (
	"flag"
	"log"
	"net/http"
	"sync"

	"github.com/gorilla/websocket"
)

// ServerRegistry tracks all connected host daemons safely across threads
type ServerRegistry struct {
	mu    sync.RWMutex
	hosts map[string]*websocket.Conn
	token string // The global pre-shared authentication token
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	// For local development, we allow connections from any origin.
	CheckOrigin: func(r *http.Request) bool { return true },
}

func main() {
	port := flag.String("port", "8080", "Port to run the central server on")
	authToken := flag.String("token", "super-secret-admin-token", "Pre-shared security token")
	flag.Parse()

	registry := &ServerRegistry{
		hosts: make(map[string]*websocket.Conn),
		token: *authToken,
	}

	// 1. Endpoint for the Windows Host Daemon to connect to
	http.HandleFunc("/register-host", registry.handleHostRegistration)

	// 2. Endpoint for your remote CLI Client/Browser to connect to
	http.HandleFunc("/connect-client", registry.handleClientConnection)

	log.Printf("[INFO] Central Coordination Server running on port :%s", *port)
	if err := http.ListenAndServe(":"+*port, nil); err != nil {
		log.Fatalf("[CRITICAL] Server failed to start: %v", err)
	}
}

// handleHostRegistration manages the inbound Windows daemon connection
func (sr *ServerRegistry) handleHostRegistration(w http.ResponseWriter, r *http.Request) {
	// Security Check: Verify incoming request has the correct token
	clientToken := r.Header.Get("X-Auth-Token")
	hostID := r.Header.Get("X-Host-ID")

	if clientToken != sr.token || hostID == "" {
		log.Printf("[REJECTED] Unauthorized host connection attempt from IP: %s", r.RemoteAddr)
		http.Error(w, "Unauthorized or missing parameters", http.StatusUnauthorized)
		return
	}

	// Upgrade the standard HTTP connection to a persistent WebSocket
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[ERROR] Failed to upgrade host connection: %v", err)
		return
	}

	// Register the host in our thread-safe map
	sr.mu.Lock()
	// If an old connection with the same ID existed, close it out
	if oldConn, exists := sr.hosts[hostID]; exists {
		_ = oldConn.Close()
	}
	sr.hosts[hostID] = conn
	sr.mu.Unlock()

	log.Printf("[ONLINE] Host '%s' registered successfully from %s", hostID, r.RemoteAddr)

	// Keep the connection alive and watch for a disconnect
	defer func() {
		sr.mu.Lock()
		delete(sr.hosts, hostID)
		sr.mu.Unlock()
		conn.Close()
		log.Printf("[OFFLINE] Host '%s' disconnected.", hostID)
	}()

	for {
		// We expect the host to respond to system pings.
		// If ReadMessage fails, it means the daemon died or disconnected.
		_, _, err := conn.ReadMessage()
		if err != nil {
			break
		}
	}
}

// handleClientConnection intercepts administrative users looking to control a host
func (sr *ServerRegistry) handleClientConnection(w http.ResponseWriter, r *http.Request) {
	// Simple query parameters for verification for now: /connect-client?token=abc&target=xyz
	clientToken := r.URL.Query().Get("token")
	targetHost := r.URL.Query().Get("target")

	if clientToken != sr.token || targetHost == "" {
		http.Error(w, "Unauthorized or missing parameters", http.StatusUnauthorized)
		return
	}

	// Read lock to check if the targeted Windows machine is online
	sr.mu.RLock()
	hostConn, online := sr.hosts[targetHost]
	sr.mu.RUnlock()

	if !online {
		log.Printf("[CLIENT WARN] Client tried to connect to offline host: %s", targetHost)
		http.Error(w, "Target host is offline or unregistered", http.StatusNotFound)
		return
	}

	log.Printf("[CONNECTING] Client authorized. Bridging to Host: %s...", targetHost)

	// Upgrade the client to a WebSocket connection
	clientConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[ERROR] Failed to upgrade client connection: %v", err)
		return
	}

	// Temporarily close client right away until Chunk 4 adds the proxy loop logic
	_ = clientConn.WriteMessage(websocket.TextMessage, []byte("Host is online! Bridge logic coming in Chunk 4."))
	clientConn.Close()

	// Triggering a mock initialization event to tell the daemon to kick off its shell
	// We send a JSON action string matching the design from Chunk 2
	startSignal := []byte(`{"action":"START_SESSION","payload":""}`)
	_ = hostConn.WriteMessage(websocket.TextMessage, startSignal)
}
