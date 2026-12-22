// The same service as ../../vulnerable-app/go, with every finding fixed.
package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os/exec"
	"time"

	"golang.org/x/text/language"
)

func users(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.QueryContext(r.Context(), "SELECT id FROM users WHERE name = ?", r.URL.Query().Get("name"))
		if err != nil {
			http.Error(w, "query failed", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
	}
}

func ping(w http.ResponseWriter, r *http.Request) {
	host, err := netip.ParseAddr(r.URL.Query().Get("host"))
	if err != nil || host.Zone() != "" {
		http.Error(w, "host must be an IP address", http.StatusBadRequest)
		return
	}
	reachable := exec.CommandContext(r.Context(), "ping", "-c", "1", "--", host.String()).Run() == nil
	fmt.Fprintf(w, "reachable: %t\n", reachable)
}

func main() {
	tags, _, _ := language.ParseAcceptLanguage("en")
	fmt.Println("languages:", tags)
	db, err := sql.Open("demo", "")
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/users", users(db))
	mux.HandleFunc("/ping", ping)
	server := &http.Server{Addr: ":8000", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}
