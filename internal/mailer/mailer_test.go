package mailer

import (
	"bufio"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/teamvault/teamvault/internal/instcfg"
)

type smtpServer struct {
	mu   sync.Mutex
	log  []string // commands and message lines
	port int
	done chan struct{}
}

func newSMTP(t *testing.T, extensions ...string) *smtpServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &smtpServer{port: l.Addr().(*net.TCPAddr).Port, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		say := func(line string) { _, _ = c.Write([]byte(line + "\r\n")) }
		say("220 test")
		in, data := bufio.NewScanner(c), false
		for in.Scan() {
			line := in.Text()
			s.mu.Lock()
			s.log = append(s.log, line)
			s.mu.Unlock()
			switch {
			case data:
				if line == "." {
					data = false
					say("250 ok")
				}
			case strings.HasPrefix(line, "EHLO"):
				for _, e := range extensions {
					say("250-" + e)
				}
				say("250 8BITMIME")
			case line == "DATA":
				data = true
				say("354 go")
			case line == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return s
}

func (s *smtpServer) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.log, "\n")
}

func (s *smtpServer) cfg() instcfg.MailConfig {
	return instcfg.MailConfig{Enabled: true, Host: "127.0.0.1", Port: s.port, From: "vault@example.com"}
}

func TestSendDelivers(t *testing.T) {
	s := newSMTP(t)
	if err := Send(s.cfg(), "", "anna@example.com", "Einladung für Anna", "Grüße\n.\nEnde"); err != nil {
		t.Fatal(err)
	}
	<-s.done
	got := s.text()
	for _, want := range []string{
		"MAIL FROM:<vault@example.com>", "RCPT TO:<anna@example.com>", "To: anna@example.com",
		"Subject: =?utf-8?q?Einladung_f=C3=BCr_Anna?=", "Grüße", "..", "Ende",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

// With TLS switched on, a server (or somebody in between) that hides STARTTLS
// must not receive the mail in clear text.
func TestSendRefusesMissingSTARTTLS(t *testing.T) {
	s := newSMTP(t)
	cfg := s.cfg()
	cfg.UseTLS = true
	if err := Send(cfg, "", "anna@example.com", "Hallo", "Text"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("err = %v", err)
	}
	<-s.done
	if got := s.text(); strings.Contains(got, "MAIL FROM") || strings.Contains(got, "Text") {
		t.Fatalf("mail was sent in clear text:\n%s", got)
	}
}

func TestSendRejectsHeaderInjection(t *testing.T) {
	cfg := instcfg.MailConfig{Enabled: true, Host: "127.0.0.1", Port: 1}
	for _, tc := range [][2]string{
		{"anna@example.com\r\nBcc: x@evil.example", "Hallo"},
		{"anna@example.com", "Hallo\r\nBcc: x@evil.example"},
	} {
		if err := Send(cfg, "", tc[0], tc[1], "Text"); err == nil || !strings.Contains(err.Error(), "line breaks") {
			t.Errorf("%q: err = %v", tc, err)
		}
	}
}

func TestSendNotConfigured(t *testing.T) {
	for _, cfg := range []instcfg.MailConfig{{Host: "h"}, {Enabled: true}} {
		if err := Send(cfg, "", "a@example.com", "s", "b"); err == nil {
			t.Errorf("%+v: expected an error", cfg)
		}
	}
}

func TestRender(t *testing.T) {
	if got := Render("{{username}} in {{tenant}}, {{username}}", "anna", "ACME"); got != "anna in ACME, anna" {
		t.Fatal(got)
	}
}
