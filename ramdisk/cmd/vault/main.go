// mpvpn-vault: encrypted state bundle for MPVPN ramdisk systems.
//
//	mpvpn-vault export -o state.vault              # whole MPVPN state below /
//	mpvpn-vault import -i state.vault              # restore it below /
//	mpvpn-vault list   -i state.vault              # decrypt and list entries
//	mpvpn-vault info   -i state.vault              # header only, no passphrase
//	mpvpn-vault put    -i SRC -o DST               # atomic copy, keeps DST.prev
//
// The passphrase comes from MPVPN_MASTER_KEY, --key-file, or a prompt on the terminal.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/KevinGandalf/mpvpn-ramdisk/internal/vault"
)

var version = "dev"

const usage = `mpvpn-vault – encrypted state bundle for MPVPN ramdisk systems

COMMANDS:
  export    Encrypt the MPVPN state into a .vault bundle
  import    Decrypt a .vault bundle and restore it
  list      Decrypt a .vault bundle and list its files (nothing is written)
  info      Show vault header (no passphrase needed)
  put       Copy a file atomically (DST.tmp + fsync + rename, keeps DST.prev)
  version   Print version

USAGE:
  mpvpn-vault export -o <out.vault> [--root /] [--include PATH]...
  mpvpn-vault export -o <out.vault> -c config.yaml [-d mpvpn.db]   (legacy)
  mpvpn-vault import -i <in.vault|-> [--root /]
  mpvpn-vault import -i <in.vault|-> -t /etc/mpvpn/                                  (legacy)
  mpvpn-vault list   -i <in.vault|->
  mpvpn-vault info   -i <in.vault>
  mpvpn-vault put    -i <src> -o <dst>

  Common: --key-file FILE   read the passphrase from FILE (first line)

DEFAULT STATE (export without -c/-d):
  /etc/mpvpn/            config.vault|yaml, vault.env, master.key
  /var/lib/mpvpn/        database, TLS certificate
  /etc/network/interfaces, /etc/hostname, /etc/shadow (if present)

ENVIRONMENT:
  MPVPN_MASTER_KEY   master passphrase (otherwise --key-file or prompt)

ENCRYPTION:
  XChaCha20-Poly1305, key from Argon2id (time=4, memory=128MB, threads=4)
  Export and put write <out>.tmp, fsync, rename atomically and keep the
  previous version as <out>.prev (and <out>.bak for older tools).
`

type opts struct {
	in, out, target, root, keyFile string
	config, db                     string
	includes                       []string
}

func parse(args []string) (opts, error) {
	o := opts{root: "/"}
	need := func(i int) (string, error) {
		if i+1 >= len(args) {
			return "", fmt.Errorf("%s needs a value", args[i])
		}
		return args[i+1], nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		var v string
		var err error
		switch a {
		case "-i", "--input", "-o", "--output", "-t", "--target", "-r", "--root", "--key-file",
			"-c", "--config", "-d", "--db", "--include":
			if v, err = need(i); err != nil {
				return o, err
			}
			i++
		default:
			return o, fmt.Errorf("unknown option %q", a)
		}
		switch a {
		case "-i", "--input":
			o.in = v
		case "-o", "--output":
			o.out = v
		case "-t", "--target":
			o.target = v
		case "-r", "--root":
			o.root = v
		case "--key-file":
			o.keyFile = v
		case "-c", "--config":
			o.config = v
		case "-d", "--db":
			o.db = v
		case "--include":
			o.includes = append(o.includes, v)
		}
	}
	return o, nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		return
	}
	cmd := os.Args[1]
	switch cmd {
	case "help", "--help", "-h":
		fmt.Print(usage)
		return
	case "version", "--version":
		fmt.Println("mpvpn-vault", version)
		return
	}
	o, err := parse(os.Args[2:])
	if err != nil {
		fail("%v", err)
	}
	switch cmd {
	case "export":
		doExport(o)
	case "import":
		doImport(o)
	case "list":
		doList(o)
	case "info":
		doInfo(o)
	case "put":
		doPut(o)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n%s", cmd, usage)
		os.Exit(2)
	}
}

func doExport(o opts) {
	if o.out == "" {
		o.out = "state.vault"
	}
	pass := passphrase(o, true)

	var data []byte
	var n int
	var err error
	if o.config != "" || o.db != "" {
		var paths []string
		for _, p := range []string{o.config, o.db} {
			if p == "" {
				continue
			}
			if _, serr := os.Stat(p); serr != nil {
				fmt.Fprintf(os.Stderr, "warning: skipping %s: %v\n", p, serr)
				continue
			}
			paths = append(paths, p)
		}
		if len(paths) == 0 {
			fail("no files to export")
		}
		data, err = vault.ExportFiles(paths, pass)
		n = len(paths)
	} else {
		inc := o.includes
		if len(inc) == 0 {
			inc = vault.DefaultIncludes
		}
		var entries []vault.Entry
		data, entries, err = vault.ExportTree(o.root, inc, pass)
		n = len(entries)
		for _, e := range entries {
			fmt.Fprintf(os.Stderr, "  + /%s (%d bytes)\n", e.Name, len(e.Data))
		}
	}
	if err != nil {
		fail("%v", err)
	}
	if o.out == "-" {
		_, err = os.Stdout.Write(data)
	} else {
		err = vault.WriteAtomic(o.out, data)
	}
	if err != nil {
		fail("writing %s: %v", o.out, err)
	}
	fmt.Fprintf(os.Stderr, "exported %d files to %s (%d bytes)\n", n, o.out, len(data))
}

func doImport(o opts) {
	data := readInput(o)
	pass := passphrase(o, false)
	if o.target != "" {
		if err := vault.ImportFiles(data, pass, o.target); err != nil {
			fail("%v", err)
		}
		fmt.Fprintf(os.Stderr, "imported vault to %s\n", o.target)
		return
	}
	rels, err := vault.ImportTree(data, pass, o.root, nil)
	if err != nil {
		fail("%v", err)
	}
	for _, r := range rels {
		fmt.Fprintf(os.Stderr, "  restored /%s\n", r)
	}
	fmt.Fprintf(os.Stderr, "imported %d files below %s\n", len(rels), o.root)
}

func doList(o opts) {
	data := readInput(o)
	entries, err := vault.OpenEntries(data, passphrase(o, false))
	if err != nil {
		fail("%v", err)
	}
	for _, e := range entries {
		fmt.Printf("%v %10d %s\n", e.Mode, len(e.Data), e.Name)
	}
}

func doPut(o opts) {
	if o.in == "" || o.out == "" {
		fail("put needs -i <src> and -o <dst>")
	}
	if err := vault.CopyAtomic(o.in, o.out); err != nil {
		fail("put %s: %v", o.out, err)
	}
}

func doInfo(o opts) {
	if o.in == "" {
		fail("-i <input.vault> required")
	}
	data, err := os.ReadFile(o.in)
	if err != nil {
		fail("%v", err)
	}
	if len(data) < 5 {
		fail("file too small to be a vault")
	}
	fmt.Printf("File:       %s\n", o.in)
	fmt.Printf("Size:       %d bytes\n", len(data))
	fmt.Printf("Magic:      %q\n", string(data[:4]))
	fmt.Printf("Version:    %d\n", data[4])
	fmt.Printf("Encryption: XChaCha20-Poly1305\n")
	fmt.Printf("KDF:        Argon2id (time=4, mem=128MB, threads=4)\n")
	if string(data[:4]) != "MPVN" {
		fmt.Printf("Status:     INVALID (bad magic)\n")
		os.Exit(1)
	}
	fmt.Printf("Status:     OK (encrypted, needs passphrase to open)\n")
}

func readInput(o opts) []byte {
	if o.in == "" {
		fail("-i <input.vault> required")
	}
	var data []byte
	var err error
	if o.in == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(o.in)
	}
	if err != nil {
		fail("reading vault: %v", err)
	}
	return data
}

// passphrase returns the full passphrase (spaces included).
func passphrase(o opts, confirm bool) string {
	if k := os.Getenv("MPVPN_MASTER_KEY"); k != "" {
		return k
	}
	if o.keyFile != "" {
		b, err := os.ReadFile(o.keyFile)
		if err != nil {
			fail("key file: %v", err)
		}
		k := strings.TrimRight(strings.SplitN(string(b), "\n", 2)[0], "\r")
		if k == "" {
			fail("key file %s is empty", o.keyFile)
		}
		return k
	}
	k, err := prompt("Master passphrase: ")
	if err != nil {
		fail("%v", err)
	}
	if confirm && isTerminal(ttyFd()) {
		k2, err := prompt("Repeat passphrase: ")
		if err != nil {
			fail("%v", err)
		}
		if k != k2 {
			fail("passphrases do not match")
		}
	}
	return k
}

var tty *os.File

func ttyFd() int {
	if tty == nil {
		if f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
			tty = f
		} else {
			tty = os.Stdin
		}
	}
	return int(tty.Fd())
}

func prompt(msg string) (string, error) {
	fd := ttyFd()
	if isTerminal(fd) {
		fmt.Fprint(tty, msg)
		b, err := readPassword(fd)
		fmt.Fprintln(tty)
		if err != nil {
			return "", err
		}
		if len(b) == 0 {
			return "", errors.New("passphrase cannot be empty")
		}
		return string(b), nil
	}
	// No terminal (pipe): read one line from stdin.
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("passphrase cannot be empty (set MPVPN_MASTER_KEY or --key-file)")
	}
	return line, nil
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}
