// File: internal/api/dashboard_handler.go
package api

import (
	"html/template"
	"log"
	"net/http"
	"path/filepath"
)

// DashboardHandler serves static HTML UI pages for the dashboard
type DashboardHandler struct {
	indexTmpl   *template.Template
	eventsTmpl  *template.Template
	iocsTmpl    *template.Template
	attacksTmpl *template.Template
}

// NewDashboardHandler loads and parses UI template files
func NewDashboardHandler(templateDir string) (*DashboardHandler, error) {
	layoutPath := filepath.Join(templateDir, "layout.html")

	indexTmpl, err := template.ParseFiles(layoutPath, filepath.Join(templateDir, "index.html"))
	if err != nil {
		return nil, err
	}

	eventsTmpl, err := template.ParseFiles(layoutPath, filepath.Join(templateDir, "events.html"))
	if err != nil {
		return nil, err
	}

	iocsTmpl, err := template.ParseFiles(layoutPath, filepath.Join(templateDir, "iocs.html"))
	if err != nil {
		return nil, err
	}

	attacksTmpl, err := template.ParseFiles(layoutPath, filepath.Join(templateDir, "attacks.html"))
	if err != nil {
		return nil, err
	}

	return &DashboardHandler{
		indexTmpl:   indexTmpl,
		eventsTmpl:  eventsTmpl,
		iocsTmpl:    iocsTmpl,
		attacksTmpl: attacksTmpl,
	}, nil
}

// HandleIndex renders the overview statistics page
func (h *DashboardHandler) HandleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.indexTmpl.ExecuteTemplate(w, "layout.html", map[string]string{"Active": "index"}); err != nil {
		log.Printf("[DASHBOARD] Failed to render index: %v", err)
		http.Error(w, "Failed to render UI", http.StatusInternalServerError)
	}
}

// HandleEvents renders the honeypot events table page
func (h *DashboardHandler) HandleEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.eventsTmpl.ExecuteTemplate(w, "layout.html", map[string]string{"Active": "events"}); err != nil {
		log.Printf("[DASHBOARD] Failed to render events: %v", err)
		http.Error(w, "Failed to render UI", http.StatusInternalServerError)
	}
}

// HandleIOCs renders the indicators of compromise list page
func (h *DashboardHandler) HandleIOCs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.iocsTmpl.ExecuteTemplate(w, "layout.html", map[string]string{"Active": "iocs"}); err != nil {
		log.Printf("[DASHBOARD] Failed to render iocs: %v", err)
		http.Error(w, "Failed to render UI", http.StatusInternalServerError)
	}
}

// HandleAttacks renders the MITRE ATT&CK technique matrix page
func (h *DashboardHandler) HandleAttacks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.attacksTmpl.ExecuteTemplate(w, "layout.html", map[string]string{"Active": "attacks"}); err != nil {
		log.Printf("[DASHBOARD] Failed to render attacks: %v", err)
		http.Error(w, "Failed to render UI", http.StatusInternalServerError)
	}
}

