package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// cookieFile keeps one session per server. Files of earlier versions did not
// say which server the session belongs to; it is dropped, never sent.
type cookieFile struct {
	Servers map[string][]*http.Cookie `json:"servers"`
}

// serverKey identifies the server (and base path) a session belongs to.
func serverKey(base string) (string, *url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return "", nil, err
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if host == "" || (scheme != "http" && scheme != "https") {
		return "", nil, errors.New("ungültige Server-Adresse: " + base)
	}
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	return scheme + "://" + net.JoinHostPort(host, port) + strings.TrimRight(u.EscapedPath(), "/"), u, nil
}

func (c *client) readCookieFile() cookieFile {
	var cf cookieFile
	if b, err := os.ReadFile(c.state); err == nil {
		_ = json.Unmarshal(b, &cf)
	}
	if cf.Servers == nil {
		cf.Servers = map[string][]*http.Cookie{}
	}
	return cf
}

func (c *client) saveCookies() error {
	if c.state == "" || c.apiKey != "" {
		return nil
	}
	_, u, err := serverKey(c.base)
	if err != nil {
		return err
	}
	return c.storeCookies(c.http.Jar.Cookies(u))
}

// storeCookies replaces the session of this server and leaves others alone.
func (c *client) storeCookies(cookies []*http.Cookie) error {
	if c.state == "" {
		return nil
	}
	key, _, err := serverKey(c.base)
	if err != nil {
		return err
	}
	cf := c.readCookieFile()
	if len(cookies) == 0 {
		delete(cf.Servers, key)
	} else {
		cf.Servers[key] = cookies
	}
	b, err := json.Marshal(cf)
	if err != nil {
		return err
	}
	dir := filepath.Dir(c.state)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "cookies-*.tmp") // created with mode 0600
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), c.state)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

func (c *client) loadCookies() error {
	if c.state == "" {
		return nil
	}
	key, u, err := serverKey(c.base)
	if err != nil {
		return err
	}
	cookies := c.readCookieFile().Servers[key]
	for _, ck := range cookies {
		ck.Secure = strings.EqualFold(u.Scheme, "https") // the jar does not hand this out
	}
	c.http.Jar.SetCookies(u, cookies)
	return nil
}

// logout ends the session on the server and forgets it here in any case.
func (c *client) logout() error {
	res, err := c.do(http.MethodPost, "/api/auth/logout", map[string]string{})
	if err == nil {
		defer res.Body.Close()
		if res.StatusCode >= 300 {
			err = errors.New(res.Status)
		}
	}
	if storeErr := c.storeCookies(nil); storeErr != nil {
		return storeErr
	}
	if err != nil {
		return errors.New("die Sitzung wurde hier gelöscht, der Server hat sie aber nicht beendet: " + err.Error())
	}
	return nil
}
