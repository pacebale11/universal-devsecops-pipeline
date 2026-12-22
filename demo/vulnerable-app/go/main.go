// DELIBERATELY VULNERABLE. Never deploy it.
package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"

	"golang.org/x/text/language"
)

func users(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		query := fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", name)
		rows, err := db.Query(query)
		if err != nil {
			http.Error(w, "query failed", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
	}
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Write(out)
}

func main() {
	tags, _, _ := language.ParseAcceptLanguage("en")
	fmt.Println("languages:", tags)
	db, err := sql.Open("demo", "")
	if err != nil {
		panic(err)
	}
	http.HandleFunc("/users", users(db))
	http.HandleFunc("/ping", ping)
	http.ListenAndServe(":8000", nil)
}
