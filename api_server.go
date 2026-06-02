package core

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kgretzky/evilginx2/database"
	"github.com/kgretzky/evilginx2/log"
)

type ApiServer struct {
	cfg        *Config
	db         *database.Database
	evilpuppet *Evilpuppet
	hp         *HttpProxy
	srv        *http.Server
}

func NewApiServer(cfg *Config, db *database.Database, ep *Evilpuppet, hp *HttpProxy) *ApiServer {
	return &ApiServer{cfg: cfg, db: db, evilpuppet: ep, hp: hp}
}

func (a *ApiServer) Start() {
	ac := a.cfg.GetApiConfig()
	if ac == nil || !ac.Enabled {
		return
	}
	bind := ac.Bind
	if bind == "" {
		bind = "127.0.0.1:31337"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", a.handleHealth)
	mux.HandleFunc("/api/v1/version", a.handleVersion)
	mux.HandleFunc("/api/v1/sessions", a.handleSessions)
	mux.HandleFunc("/api/v1/sessions/", a.handleSessionByID)
	mux.HandleFunc("/api/v1/phishlets", a.handlePhishlets)
	mux.HandleFunc("/api/v1/lures", a.handleLures)
	mux.HandleFunc("/api/v1/puppet/telemetry", a.handlePuppetTelemetry)
	mux.HandleFunc("/api/v1/puppet/events", a.handlePuppetEvents)
	mux.HandleFunc("/api/v1/puppet/launch", a.handlePuppetLaunch)
	mux.HandleFunc("/api/v1/puppet/status", a.handlePuppetStatus)

	a.srv = &http.Server{
		Addr:         bind,
		Handler:      a.authMiddleware(mux),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	go func() {
		log.Info("api: listening on %s (sqlite: %s)", bind, a.db.Path())
		if err := a.srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("api: %v", err)
		}
	}()
}

func (a *ApiServer) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ac := a.cfg.GetApiConfig()
		if ac.ApiKey == "" {
			next.ServeHTTP(w, r)
			return
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || strings.TrimPrefix(auth, "Bearer ") != ac.ApiKey {
			apiError(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *ApiServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]interface{}{"status": "ok", "database": "sqlite"})
}

func (a *ApiServer) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]interface{}{
		"version": VERSION,
		"name":    "evilginx",
	})
}

func (a *ApiServer) handleSessions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		sessions, err := a.db.ListSessions()
		if err != nil {
			apiError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, sessions)
	default:
		apiError(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *ApiServer) handleSessionByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/")
	if idStr == "" {
		apiError(w, "missing session id", http.StatusBadRequest)
		return
	}
	if strings.Contains(idStr, "/") {
		apiError(w, "invalid path", http.StatusBadRequest)
		return
	}

	if r.Method == http.MethodDelete {
		if numID, err := strconv.Atoi(idStr); err == nil {
			if err := a.db.DeleteSessionById(numID); err != nil {
				apiError(w, err.Error(), http.StatusNotFound)
				return
			}
			writeJSON(w, map[string]string{"deleted": idStr})
			return
		}
		if err := a.db.DeleteSession(idStr); err != nil {
			apiError(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, map[string]string{"deleted": idStr})
		return
	}

	if r.Method != http.MethodGet {
		apiError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if numID, err := strconv.Atoi(idStr); err == nil {
		s, err := a.db.GetSessionById(numID)
		if err != nil {
			apiError(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, s)
		return
	}

	s, err := a.db.GetSessionBySid(idStr)
	if err != nil {
		apiError(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, s)
}

func (a *ApiServer) handlePhishlets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	type row struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
		Visible bool   `json:"visible"`
		Host    string `json:"hostname"`
	}
	var out []row
	for _, name := range a.cfg.GetPhishletNames() {
		pc := a.cfg.PhishletConfig(name)
		out = append(out, row{
			Name:    name,
			Enabled: a.cfg.IsSiteEnabled(name),
			Visible: pc.Visible,
			Host:    pc.Hostname,
		})
	}
	writeJSON(w, out)
}

func (a *ApiServer) handleLures(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, a.cfg.lures)
}

func (a *ApiServer) handlePuppetTelemetry(w http.ResponseWriter, r *http.Request) {
	if a.evilpuppet == nil {
		apiError(w, "evilpuppet not configured", http.StatusServiceUnavailable)
		return
	}
	a.evilpuppet.HandleTelemetry(w, r, a.db)
}

func (a *ApiServer) handlePuppetStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || a.evilpuppet == nil || a.evilpuppet.CDP() == nil {
		apiError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, a.evilpuppet.CDP().Status())
}

func (a *ApiServer) handlePuppetLaunch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || a.evilpuppet == nil || a.evilpuppet.CDP() == nil {
		apiError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		URL   string `json:"url"`
		Proxy string `json:"proxy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiError(w, err.Error(), http.StatusBadRequest)
		return
	}
	sid, result, err := a.evilpuppet.CDP().LaunchURL(req.URL, req.Proxy)
	if err != nil {
		apiError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]interface{}{"session_id": sid, "result": result})
}

func (a *ApiServer) handlePuppetEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sid := r.URL.Query().Get("session_id")
	events, err := a.db.ListPuppetEvents(sid, 200)
	if err != nil {
		apiError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, events)
}

func apiError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
