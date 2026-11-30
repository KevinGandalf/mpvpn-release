package brand

import (
	"fmt"
	"io"
	"os"
)

const (
	cC = "\033[36m" // cyan – shield
	cG = "\033[32m" // green – lock / slash
	cB = "\033[1m"  // bold
	cD = "\033[90m" // dim
	cR = "\033[0m"
)

// ASCII is the color banner (ANSI). Fine in a real terminal and in journalctl -o cat.
const ASCII = cC + `
            ____
          .'    '.
         /   ` + cG + `/\` + cC + `   \
        |   ` + cG + `/  \` + cC + `   |
        |  | ` + cG + `[]` + cC + ` |  |
        |   ` + cG + `\  /` + cC + `   |
         \   ` + cG + `\/` + cC + `   /
          '.____.'
` + cR + cB + `     __  __ ____     ______  _   _
    |  \/  |  _ \ \   / /  _ \| \ | |
    | \  / | |_) \ \ / /| |_) |  \| |
    | |\/| |  __/ \ V / |  __/| |\  |
    |_|  |_|_|     \_/  |_|   |_| \_|
` + cR + `           ` + cG + `Multipath VPN` + cR + `
    ` + cD + `Self-hosted. Open source. Privacy-first` + cR + `
`

const ASCIIPlain = `
            ____
          .'    '.
         /   /\   \
        |   /  \   |
        |  | [] |  |
        |   \  /   |
         \   \/   /
          '.____.'
     __  __ ____     ______  _   _
    |  \/  |  _ \ \   / /  _ \| \ | |
    | \  / | |_) \ \ / /| |_) |  \| |
    | |\/| |  __/ \ V / |  __/| |\  |
    |_|  |_|_|     \_/  |_|   |_| \_|
           Multipath VPN
    Self-hosted. Open source. Privacy-first
`

func Fprint(w io.Writer) {
	if file, ok := w.(*os.File); ok {
		if fi, err := file.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprint(w, ASCII)
			return
		}
	}
	fmt.Fprint(w, ASCIIPlain)
}

func Print() { Fprint(os.Stderr) }
