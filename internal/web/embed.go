// Package web embeds the dashboard's static frontend assets so the built
// binary is fully self-contained (no external asset directory needed at
// runtime — important for copying it onto a lab VM or CTF box).
package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static
var staticFS embed.FS

// Handler serves the embedded dashboard at "/".
func Handler() http.Handler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	return http.FileServerFS(sub)
}
