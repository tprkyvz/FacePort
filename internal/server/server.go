package server

import (
	"net/http"
	"sync"
	"time"

	"portscanner/internal/scanner"
	"portscanner/internal/store"
	"portscanner/internal/web"
)

type Server struct {
	db     *store.DB
	engine *scanner.Engine

	hubsMu sync.Mutex
	hubs   map[int64]*hub

	handler http.Handler
}

func New(db *store.DB, engine *scanner.Engine) *Server {
	s := &Server{
		db:     db,
		engine: engine,
		hubs:   make(map[int64]*hub),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/scans", s.handleCreateScan)
	mux.HandleFunc("GET /api/scans", s.handleListScans)
	mux.HandleFunc("GET /api/scans/{id}", s.handleGetScan)
	mux.HandleFunc("GET /api/healthz", s.handleHealthz)
	mux.HandleFunc("GET /ws/scans/{id}", s.handleWS)
	mux.Handle("/", web.Handler())

	s.handler = mux
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// NewHTTPServer wraps the Server in an *http.Server with sane timeouts.
func NewHTTPServer(addr string, s *Server) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		// WebSocket connections are long-lived, so no blanket
		// WriteTimeout/ReadTimeout is set here.
	}
}
