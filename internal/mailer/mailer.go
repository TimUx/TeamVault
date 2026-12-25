package mailer

import (
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/tlsutil"
)

// sendTimeout covers the whole SMTP conversation, so a silent server cannot
// block a request forever.
const sendTimeout = 30 * time.Second

// Send renders a simple plaintext template and delivers via SMTP.
// Never include vault secrets in templates (Prinzip 1).
// caPEM is the instance company-root bundle (may be empty → system CAs).
func Send(cfg instcfg.MailConfig, caPEM, to, subject, body string) error {
	if !cfg.Enabled {
		return fmt.Errorf("mail not configured")
	}
	return SendTest(cfg, caPEM, to, subject, body)
}

// SendTest is Send for settings that are not switched on yet.
func SendTest(cfg instcfg.MailConfig, caPEM, to, subject, body string) error {
	if cfg.Host == "" || to == "" {
		return fmt.Errorf("mail not configured")
	}
	port := cfg.Port
	if port == 0 {
		port = 587
	}
	from := cfg.From
	if from == "" {
		from = "teamvault@localhost"
	}
	for _, v := range []string{from, to, subject} {
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("mail header must not contain line breaks")
		}
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	msg := []byte("From: " + from + "\r\n" +
		"To: " + to + "\r\n" +
		"Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
		body + "\r\n")
	var auth smtp.Auth
	if cfg.Username != "" {
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
	}
	tlsCfg, err := tlsutil.ClientConfig(cfg.Host, caPEM, false)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(sendTimeout))
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Close() }()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	} else if cfg.UseTLS {
		return fmt.Errorf("mail server does not offer STARTTLS, nothing was sent")
	}
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func Render(tpl, username, tenant string) string {
	s := tpl
	s = strings.ReplaceAll(s, "{{username}}", username)
	s = strings.ReplaceAll(s, "{{tenant}}", tenant)
	return s
}
