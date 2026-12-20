//go:build ignore

// httpd serves a directory over plain HTTP; tests/ipsec-pq-interop.sh runs it
// inside the strongSwan container as the target behind the tunnel.
package main

import (
	"flag"
	"log"
	"net/http"
)

func main() {
	addr := flag.String("addr", "172.31.255.1:8080", "listen address")
	dir := flag.String("dir", ".", "directory")
	flag.Parse()
	log.Fatal(http.ListenAndServe(*addr, http.FileServer(http.Dir(*dir))))
}
