package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"portscanner/internal/scanner"
	"portscanner/internal/store"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	var req createScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.Target == "" {
		writeError(w, http.StatusBadRequest, "target is required")
		return
	}
	if req.PortSpec == "" {
		writeError(w, http.StatusBadRequest, "port_spec is required")
		return
	}
	if req.ScanType == "" {
		req.ScanType = string(scanner.ScanTypeConnect)
	}
	switch req.ScanType {
	case string(scanner.ScanTypeConnect):
		// always available
	case string(scanner.ScanTypeSYN):
		if !scanner.CheckRawCapability() {
			writeError(w, http.StatusBadRequest, "SYN scan requires raw capture privileges — run scripts/setcap.sh on the built binary (see README)")
			return
		}
	case string(scanner.ScanTypeUDP):
		if !scanner.CheckRawCapability() {
			writeError(w, http.StatusBadRequest, "UDP scan requires raw capture privileges — run scripts/setcap.sh on the built binary (see README)")
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "scan_type \""+req.ScanType+"\" is not available yet (supported: \"connect\", \"syn\", \"udp\")")
		return
	}

	if _, err := scanner.ParsePortSpec(req.PortSpec); err != nil {
		writeError(w, http.StatusBadRequest, "invalid port_spec: "+err.Error())
		return
	}

	scanID, err := s.db.InsertScan(r.Context(), req.Target, req.ScanType, req.PortSpec)
	if err != nil {
		log.Printf("insert scan: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to create scan")
		return
	}

	sreq := scanner.ScanRequest{
		Target:      req.Target,
		PortSpec:    req.PortSpec,
		ScanType:    scanner.ScanType(req.ScanType),
		Concurrency: req.Concurrency,
		RatePPS:     req.RatePPS,
	}
	if req.TimeoutMS > 0 {
		sreq.Timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}

	go s.runScan(scanID, sreq)

	writeJSON(w, http.StatusAccepted, createScanResponse{ScanID: scanID})
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	scans, err := s.db.ListScans(r.Context())
	if err != nil {
		log.Printf("list scans: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to list scans")
		return
	}
	if scans == nil {
		scans = []store.ScanSummary{}
	}
	writeJSON(w, http.StatusOK, scans)
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid scan id")
		return
	}

	detail, err := s.db.GetScan(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "scan not found")
			return
		}
		log.Printf("get scan %d: %v", id, err)
		writeError(w, http.StatusInternalServerError, "failed to load scan")
		return
	}

	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	// SYN and UDP scanning need the same raw capture privilege, checked
	// live so it reflects setcap/sudo/container-capability changes without
	// a restart being required to notice them.
	hasRaw := scanner.CheckRawCapability()
	writeJSON(w, http.StatusOK, healthzResponse{SYN: hasRaw, UDP: hasRaw})
}
