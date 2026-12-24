package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"golang.org/x/term"
)

// Arguments are visible in the process list and end up in the shell history.
// Secret values therefore come from a file, from standard input or a prompt.

var stdinUsed bool

// readInput reads a secret value from a file. "-" means standard input, or a
// hidden prompt when a single line is expected and nothing is piped in.
func readInput(path, label string, singleLine bool) (string, error) {
	if path != "-" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return trimInput(b, singleLine), nil
	}
	if singleLine && term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := readSecret(label + ": ")
		defer zero(b)
		return string(b), err
	}
	if stdinUsed {
		return "", errors.New("die Standardeingabe (-) kann nur für einen Wert verwendet werden")
	}
	stdinUsed = true
	b, err := io.ReadAll(os.Stdin)
	if err != nil {
		return "", err
	}
	return trimInput(b, singleLine), nil
}

func trimInput(b []byte, singleLine bool) string {
	if singleLine {
		return strings.TrimRight(string(b), "\r\n")
	}
	return string(b)
}

// openTerminal lets prompts work while standard input carries a value.
func openTerminal() (in *os.File, done func(), err error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return os.Stdin, func() {}, nil
	}
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, errors.New("für die Passwortabfrage wird ein Terminal benötigt")
	}
	return f, func() { _ = f.Close() }, nil
}

// secretArgs are flags that carry a secret in the argument itself.
var secretArgs = map[string]string{
	"api-key":     "-api-key-file oder TEAMVAULT_API_KEY",
	"password":    "-password-file",
	"totp":        "-totp-file",
	"ssh-private": "-ssh-private-file",
	"s3-secret":   "-s3-secret-file",
}

func warnSecretArgs(w io.Writer, fs *flag.FlagSet) {
	fs.Visit(func(f *flag.Flag) {
		if use, ok := secretArgs[f.Name]; ok && f.Value.String() != "" {
			warnSecretArg(w, "-"+f.Name, use)
		}
	})
}

func warnSecretArg(w io.Writer, name, use string) {
	fmt.Fprintf(w, "WARNUNG: %s mit Wert ist veraltet: Das Geheimnis steht in Prozessliste und Shell-Historie. Stattdessen %s verwenden.\n", name, use)
}

// resolveSecretFile replaces a value by the content of its -…-file flag.
func resolveSecretFile(provided map[string]bool, name, label, path string, value *string) error {
	if !provided[name+"-file"] {
		return nil
	}
	if provided[name] {
		return fmt.Errorf("-%s und -%s-file schließen sich aus", name, name)
	}
	v, err := readInput(path, label, true)
	if err != nil {
		return err
	}
	*value = v
	provided[name] = true
	return nil
}
