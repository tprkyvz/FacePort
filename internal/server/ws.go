package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"portscanner/internal/store"
)

// hub fans out wsMessage frames for a single scan to all connected
// dashboard clients.
type hub struct {
	mu      sync.Mutex
	clients map[*websocket.Conn]struct{}
}

func newHub() *hub {
	return &hub{clients: make(map[*websocket.Conn]struct{})}
}

func (h *hub) subscribe(conn *websocket.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clients[conn] = struct{}{}
}

func (h *hub) unsubscribe(conn *websocket.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.clients, conn)
}

// broadcast sends msg to every subscribed client, dropping any that fail
// to write (they'll be cleaned up when their read loop notices the close).
func (h *hub) broadcast(msg wsMessage) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	for conn := range h.clients {
		conn.SetWriteDeadline(deadlineIn5s())
		_ = conn.WriteMessage(websocket.TextMessage, data)
	}
}

func (s *Server) getOrCreateHub(scanID int64) *hub {
	s.hubsMu.Lock()
	defer s.hubsMu.Unlock()
	h, ok := s.hubs[scanID]
	if !ok {
		h = newHub()
		s.hubs[scanID] = h
	}
	return h
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	// This is a local scanning tool served by the same process as the
	// dashboard; the server binds to localhost by default (see main.go),
	// so origin checks add little and would only get in the way of
	// tunneling the dashboard over SSH port-forwarding during a CTF.
	CheckOrigin: func(r *http.Request) bool { return true },
}

func deadlineIn5s() time.Time {
	return time.Now().Add(5 * time.Second)
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid scan id", http.StatusBadRequest)
		return
	}

	if _, err := s.db.GetScan(r.Context(), id); err != nil {
		http.Error(w, "scan not found", http.StatusNotFound)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	// Subscribe before re-checking status: this way, if the scan finishes
	// in the window between our initial GetScan and now, we still catch
	// the live broadcast rather than missing it.
	h := s.getOrCreateHub(id)
	h.subscribe(conn)
	defer h.unsubscribe(conn)

	// Fast/small scans can complete before the dashboard finishes the WS
	// handshake, in which case the hub already broadcast its terminal
	// frame to zero subscribers. Re-fetch status now that we're
	// subscribed and synthesize the terminal frame directly if it's
	// already done, so the client never hangs waiting for a message
	// that already happened. A harmless duplicate is possible if the
	// scan completes in the narrow window between subscribing and this
	// check, since the live broadcast would also reach us.
	if fresh, err := s.db.GetScan(r.Context(), id); err == nil && fresh.Status != string(store.ScanStatusRunning) {
		if fresh.Status == string(store.ScanStatusError) {
			h.broadcast(wsMessage{Type: "scan_error", Message: fresh.ErrorMessage})
		} else {
			h.broadcast(wsMessage{Type: "scan_complete"})
		}
	}

	// We don't expect inbound messages from the client; block on reads
	// purely to detect the connection closing.
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
	}
}
