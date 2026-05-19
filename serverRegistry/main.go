package serverRegistry

import (
	"fmt"
	"log"
	"net/http"
	"sync"

	"github.com/gorilla/websocket"
)

type HostSession struct {
	Conn        *websocket.Conn
	SessionBusy chan bool // true when active, false when idle again
}

// ServerRegistry tracks all connected host daemons safely across threads
type ServerRegistry struct {
	Mu    sync.RWMutex
	Hosts map[string]*HostSession
	Token string // The global pre-shared authentication token
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	// For local development, we allow connections from any origin.
	CheckOrigin: func(r *http.Request) bool { return true },
}

// handleHostRegistration manages the inbound Windows daemon connection
func (sr *ServerRegistry) HandleHostRegistration(w http.ResponseWriter, r *http.Request) {
	// Security Check: Verify incoming request has the correct token
	clientToken := r.Header.Get("X-Auth-Token")
	hostID := r.Header.Get("X-Host-ID")

	if clientToken != sr.Token || hostID == "" {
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

	hostSession := &HostSession{
		Conn:        conn,
		SessionBusy: make(chan bool),
	}

	// Register the host in our thread-safe map
	// If an old connection with the same ID existed, close it out
	sr.Mu.Lock()
	if oldSession, exists := sr.Hosts[hostID]; exists {
		_ = oldSession.Conn.Close()
	}
	sr.Hosts[hostID] = hostSession
	sr.Mu.Unlock()

	log.Printf("[ONLINE] Host '%s' registered successfully from %s", hostID, r.RemoteAddr)

	defer sr.ClearConn(hostID, hostSession.Conn)

	for busy := range hostSession.SessionBusy {
		if !busy {
			return
		}
	}

}

// handleClientConnection intercepts administrative users looking to control a host
func (sr *ServerRegistry) HandleClientConnection(w http.ResponseWriter, r *http.Request) {
	hostSession, targetHost, valid := sr.authorize(w, r)
	if !valid {
		return
	}

	// Upgrade the client to a WebSocket connection
	clientConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[ERROR] Failed to upgrade client connection: %v", err)
		return
	}
	defer clientConn.Close()

	hostSession.SessionBusy <- true
	hostConn := hostSession.Conn
	log.Printf("[BRIDGE] Establishing session bridge for Host: %s", targetHost)

	// Send signaling command to tell the Windows Daemon to spin up PowerShell
	startSignal := []byte(`{"action":"START_SESSION","payload":""}`)
	if err := hostConn.WriteMessage(websocket.TextMessage, startSignal); err != nil {
		log.Printf("[ERROR] Failed to signal host daemon: %v", err)
		return
	}

	// Use a channel to synchronize the lifecycle of our data pipes
	pipeErrorChan := make(chan error, 2)

	// Pipe 1: Host Daemon stdout -> Client terminal display
	go func() {
		for {
			msgType, data, err := hostConn.ReadMessage()
			if err != nil {
				pipeErrorChan <- err
				hostSession.SessionBusy <- false
				return
			}
			// Forward shell output up to the client interface
			err = clientConn.WriteMessage(msgType, data)
			if err != nil {
				pipeErrorChan <- err
				return
			}
		}
	}()

	// Pipe 1: Client inputs -> Host Daemon stdin
	go func() {
		for {
			msgType, data, err := clientConn.ReadMessage()
			if err != nil {
				pipeErrorChan <- fmt.Errorf("Read from client: %s", err)
				return
			}
			// Forward input payload down to the host daemon
			err = hostConn.WriteMessage(msgType, data)
			if err != nil {
				pipeErrorChan <- fmt.Errorf("Write to host: %s", err)
				hostSession.SessionBusy <- false
				return
			}
		}
	}()

	// Block here until either the client or the host encounters an error/disconnects
	faultErr := <-pipeErrorChan
	log.Printf("[BRIDGE TORN DOWN] Session terminated cleanly. Context: %v", faultErr)

	// Send clean stop request to the daemon to ensure process termination
	stopSignal := []byte(`{"action":"STOP_SESSION","payload":""}`)
	_ = hostConn.WriteMessage(websocket.TextMessage, stopSignal)
}

func (sr *ServerRegistry) authorize(w http.ResponseWriter, r *http.Request) (*HostSession, string, bool) {

	// Simple query parameters for verification for now: /connect-client?token=abc&target=xyz
	clientToken := r.URL.Query().Get("token")
	targetHost := r.URL.Query().Get("target")

	if clientToken != sr.Token || targetHost == "" {
		http.Error(w, "Unauthorized or missing parameters", http.StatusUnauthorized)
		return nil, "", false
	}

	// Read lock to check if the targeted Windows machine is online
	sr.Mu.RLock()
	hostSession, online := sr.Hosts[targetHost]
	sr.Mu.RUnlock()
	if !online {
		log.Printf("[CLIENT WARN] Target host '%s' is offline.", targetHost)
		http.Error(w, "Target host is offline", http.StatusNotFound)
		return nil, "", false
	}
	log.Println("[CONNECTING] Client authorized")
	return hostSession, targetHost, true
}

func (sr *ServerRegistry) ClearConn(hostID string, conn *websocket.Conn) {
	sr.Mu.Lock()
	delete(sr.Hosts, hostID)
	sr.Mu.Unlock()
	conn.Close()
	log.Printf("[OFFLINE] Host '%s' disconnected.", hostID)
}
