package brand

import (
	_ "embed"
	"net/http"
)

//go:embed logo.png
var LogoPNG []byte

func LogoHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(LogoPNG)
	}
}
