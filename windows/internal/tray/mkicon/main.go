// mkicon writes the program's icon file for the installer: mkicon <file.ico>
package main

import (
	"log"
	"os"

	"github.com/KevinGandalf/mpvpn-win/internal/tray"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("mkicon <file.ico>")
	}
	b, err := tray.ICO(tray.Logo, 16, 20, 24, 32, 48, 64, 256)
	if err == nil {
		err = os.WriteFile(os.Args[1], b, 0o644)
	}
	if err != nil {
		log.Fatal(err)
	}
}
