// File: internal/api/dashboard_handler.go
package api

import (
	"html/template"
	"log"
	"net/http"
	"path/filepath"
)

// DashboardHandler phục vụ các trang giao diện HTML tĩnh cho dashboard
type DashboardHandler struct {
	indexTmpl   *template.Template
	eventsTmpl  *template.Template
	iocsTmpl    *template.Template
	attacksTmpl *template.Template
}

// NewDashboardHandler nạp và biên dịch các file template giao diện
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

// HandleIndex hiển thị trang tổng quan thống kê
func (h *DashboardHandler) HandleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.indexTmpl.ExecuteTemplate(w, "layout.html", map[string]string{"Active": "index"}); err != nil {
		log.Printf("[DASHBOARD] Lỗi render index: %v", err)
		http.Error(w, "Lỗi hiển thị giao diện", http.StatusInternalServerError)
	}
}

// HandleEvents hiển thị trang bảng sự kiện honeypot
func (h *DashboardHandler) HandleEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.eventsTmpl.ExecuteTemplate(w, "layout.html", map[string]string{"Active": "events"}); err != nil {
		log.Printf("[DASHBOARD] Lỗi render events: %v", err)
		http.Error(w, "Lỗi hiển thị giao diện", http.StatusInternalServerError)
	}
}

// HandleIOCs hiển thị trang danh sách chỉ báo xâm phạm
func (h *DashboardHandler) HandleIOCs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.iocsTmpl.ExecuteTemplate(w, "layout.html", map[string]string{"Active": "iocs"}); err != nil {
		log.Printf("[DASHBOARD] Lỗi render iocs: %v", err)
		http.Error(w, "Lỗi hiển thị giao diện", http.StatusInternalServerError)
	}
}

// HandleAttacks hiển thị trang ma trận kỹ thuật tấn công ATT&CK
func (h *DashboardHandler) HandleAttacks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.attacksTmpl.ExecuteTemplate(w, "layout.html", map[string]string{"Active": "attacks"}); err != nil {
		log.Printf("[DASHBOARD] Lỗi render attacks: %v", err)
		http.Error(w, "Lỗi hiển thị giao diện", http.StatusInternalServerError)
	}
}

