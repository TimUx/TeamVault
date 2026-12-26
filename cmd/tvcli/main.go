// Command tvcli is the TeamVault command-line client.
//
// Security: all vault decrypt/encrypt uses internal/cryptocore (Phase 2).
// The server never sees master passwords or plaintext secrets.
//
// Standalone binaries: build with CGO_ENABLED=0 for linux/windows (see scripts/build-tvcli.*).
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/keydir"
	"github.com/teamvault/teamvault/internal/shamir"
	"github.com/teamvault/teamvault/internal/versioncheck"
	"golang.org/x/term"
)

// Set via -ldflags "-X main.version=… -X main.commit=…"
var (
	version = "dev"
	commit  = "none"
)

func main() {
	base := flag.String("base", envOr("TEAMVAULT_BASE", "http://127.0.0.1:8080"), "API base URL")
	// No environment value as default: "-help" would print the key.
	apiKey := flag.String("api-key", "", "deprecated: use -api-key-file or TEAMVAULT_API_KEY")
	apiKeyFile := flag.String("api-key-file", "", "file with the API key (- = standard input)")
	flag.Parse()
	args := flag.Args()
	if len(args) < 1 {
		usage()
		os.Exit(2)
	}
	if args[0] == "version" || args[0] == "-version" || args[0] == "--version" {
		fmt.Printf("tvcli %s (%s) %s/%s\n", version, commit, runtime.GOOS, runtime.GOARCH)
		return
	}
	if plainHTTP(*base) {
		fmt.Fprintln(os.Stderr, "WARNUNG: Verbindung ohne HTTPS. Login-Passwort und Sitzung sind im Netzwerk mitlesbar.")
	}
	warnSecretArgs(os.Stderr, flag.CommandLine)
	key := *apiKey
	switch {
	case args[0] == "login" || args[0] == "logout": // about the stored session
		key = ""
	case *apiKeyFile != "":
		var err error
		if key, err = readInput(*apiKeyFile, "API-Key", true); err != nil {
			fatal(err)
		}
	case key == "":
		key = os.Getenv("TEAMVAULT_API_KEY")
	}
	c, err := newClient(*base, key)
	if err != nil {
		fatal(err)
	}
	switch args[0] {
	case "escrow-split":
		fs := flag.NewFlagSet("escrow-split", flag.ExitOnError)
		k := fs.Int("k", 3, "threshold")
		n := fs.Int("n", 5, "parts")
		in := fs.String("in", "", "file with raw escrow private key (32 bytes) or base64")
		_ = fs.Parse(args[1:])
		if err := escrowSplit(*k, *n, *in); err != nil {
			fatal(err)
		}
	case "escrow-combine":
		fs := flag.NewFlagSet("escrow-combine", flag.ExitOnError)
		_ = fs.Parse(args[1:])
		if err := escrowCombine(fs.Args()); err != nil {
			fatal(err)
		}
	case "login":
		fs := flag.NewFlagSet("login", flag.ExitOnError)
		tenant := fs.String("tenant", "", "tenant slug")
		user := fs.String("user", "", "username")
		_ = fs.Parse(args[1:])
		if *tenant == "" || *user == "" {
			fatal(fmt.Errorf("login requires -tenant and -user"))
		}
		pw, err := readSecret("Login password: ")
		if err != nil {
			fatal(err)
		}
		totp, _ := readOptional("TOTP (optional): ")
		if err := c.login(*tenant, *user, string(pw), totp); err != nil {
			fatal(err)
		}
		zero(pw)
		fmt.Println("logged in (session cookie stored)")
	case "logout":
		if err := c.logout(); err != nil {
			fatal(err)
		}
		fmt.Println("logged out")
	case "secrets":
		if len(args) < 2 {
			fatal(fmt.Errorf("secrets requires list|get|create|update"))
		}
		switch args[1] {
		case "list":
			if err := c.secretsList(); err != nil {
				fatal(err)
			}
		case "get":
			fs := flag.NewFlagSet("get", flag.ExitOnError)
			id := fs.String("id", "", "secret id")
			_ = fs.Parse(args[2:])
			if *id == "" && fs.NArg() > 0 {
				*id = fs.Arg(0)
			}
			if *id == "" {
				fatal(fmt.Errorf("get requires -id"))
			}
			if err := c.secretsGet(*id); err != nil {
				fatal(err)
			}
		case "create", "update":
			fs := flag.NewFlagSet(args[1], flag.ExitOnError)
			id := fs.String("id", "", "secret id (update only)")
			title := fs.String("title", "", "title (required for create)")
			user := fs.String("username", "", "username field")
			pass := fs.String("password", "", "deprecated: use -password-file")
			passFile := fs.String("password-file", "", "file with the password (- = standard input or prompt)")
			urlsFlag := fs.String("urls", "", "URLs separated by ;")
			urlFlags := stringSlice{}
			fs.Var(&urlFlags, "url", "single URL (repeatable)")
			notes := fs.String("notes", "", "notes")
			totp := fs.String("totp", "", "deprecated: use -totp-file")
			totpFile := fs.String("totp-file", "", "file with TOTP seed or otpauth URL (- = standard input or prompt)")
			tags := fs.String("tags", "", "comma-separated tags")
			favorite := fs.Bool("favorite", false, "mark favorite")
			folder := fs.String("folder", "", "collection / folder id")
			visibility := fs.String("visibility", "private", "private or shared (create)")
			shareUsers := stringSlice{}
			shareGroups := stringSlice{}
			fs.Var(&shareUsers, "share-user", "user id to share with (repeatable; create)")
			fs.Var(&shareGroups, "share-group", "group id to share with (repeatable; create)")
			acceptKeys := fs.Bool("accept-changed-keys", false, "accept new or changed recipient keys after comparing the fingerprints (create)")
			sshPriv := fs.String("ssh-private", "", "deprecated: use -ssh-private-file")
			sshPrivFile := fs.String("ssh-private-file", "", "SSH private key file (- = standard input)")
			sshPub := fs.String("ssh-public", "", "SSH public key")
			sshPubFile := fs.String("ssh-public-file", "", "SSH public key file")
			s3Access := fs.String("s3-access", "", "S3 access key")
			s3Secret := fs.String("s3-secret", "", "deprecated: use -s3-secret-file")
			s3SecretFile := fs.String("s3-secret-file", "", "file with the S3 secret key (- = standard input or prompt)")
			cert := fs.String("cert", "", "certificate PEM text")
			certFile := fs.String("cert-file", "", "certificate PEM file")
			extraFlags := stringSlice{}
			extraFileFlags := stringSlice{}
			fs.Var(&extraFlags, "extra", "custom field type=label:value (repeatable; type=text|secret)")
			fs.Var(&extraFileFlags, "extra-file", "custom field type=label:path (repeatable)")
			_ = fs.Parse(args[2:])
			provided := map[string]bool{}
			fs.Visit(func(f *flag.Flag) { provided[f.Name] = true })
			warnSecretArgs(os.Stderr, fs)
			for _, e := range extraFlags {
				if strings.HasPrefix(strings.TrimSpace(e), "secret=") {
					warnSecretArg(os.Stderr, "-extra secret=…", "-extra-file")
					break
				}
			}
			if args[1] == "update" {
				if *id == "" && fs.NArg() > 0 {
					*id = fs.Arg(0)
				}
				if *id == "" {
					fatal(fmt.Errorf("update requires -id"))
				}
			} else if *title == "" {
				fatal(fmt.Errorf("create requires -title"))
			}
			for _, f := range []struct {
				name, label, path string
				value             *string
			}{
				{"password", "Secret password", *passFile, pass},
				{"totp", "TOTP seed", *totpFile, totp},
				{"s3-secret", "S3 secret key", *s3SecretFile, s3Secret},
			} {
				if err := resolveSecretFile(provided, f.name, f.label, f.path, f.value); err != nil {
					fatal(err)
				}
			}
			in := secretFlagInput{
				title: *title, username: *user, password: *pass,
				urlsFlag: *urlsFlag, urlFlags: urlFlags, notes: *notes, totp: *totp,
				tags: *tags, favorite: *favorite, folder: *folder, visibility: *visibility,
				shareUsers: shareUsers, shareGroups: shareGroups, acceptKeys: *acceptKeys,
				sshPriv: *sshPriv, sshPrivFile: *sshPrivFile, sshPub: *sshPub, sshPubFile: *sshPubFile,
				s3Access: *s3Access, s3Secret: *s3Secret, cert: *cert, certFile: *certFile,
				extraFlags: extraFlags, extraFileFlags: extraFileFlags,
				provided: provided,
			}
			if args[1] == "create" {
				opts, err := secretOptsFromFlags(in, true)
				if err != nil {
					fatal(err)
				}
				if err := c.secretsCreate(opts); err != nil {
					fatal(err)
				}
				fmt.Println("created")
			} else {
				if err := c.secretsUpdate(*id, in); err != nil {
					fatal(err)
				}
				fmt.Println("updated")
			}
		default:
			fatal(fmt.Errorf("unknown secrets subcommand"))
		}
	case "whoami":
		me, err := c.getJSON("/api/me")
		if err != nil {
			fatal(err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(me)
	case "update-check":
		if err := c.updateCheck(); err != nil {
			fatal(err)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `tvcli — TeamVault CLI (standalone; client-side crypto via cryptocore)

Usage:
  tvcli -base URL login -tenant SLUG -user NAME
  tvcli -base URL logout
  tvcli [-api-key-file PATH] whoami
  tvcli secrets list
  tvcli secrets get -id ID
  tvcli secrets create -title TITLE [-username U] [-password-file PATH]
      [-url URL]… [-urls "a;b"] [-notes N] [-totp-file PATH] [-tags t1,t2] [-favorite]
      [-folder NAME] [-visibility private|shared]
      [-share-user UID]… [-share-group GID]… [-accept-changed-keys]
      [-ssh-private-file PATH] [-ssh-public TEXT|-ssh-public-file PATH]
      [-s3-access KEY] [-s3-secret-file PATH]
      [-cert PEM|-cert-file PATH]
      [-extra type=label:value]… [-extra-file type=label:path]…
  tvcli secrets update -id ID [-title T] [-username U] … (same field flags as create)

  tvcli escrow-split -k 3 -n 5 -in escrow.sk
  tvcli escrow-combine share1.txt share2.txt share3.txt
  tvcli -base URL update-check
  tvcli version

Auth: session per server address after login, or TEAMVAULT_API_KEY / -api-key-file.
Secret values: PATH "-" reads standard input, or asks without echo in a terminal.
  Passing them as arguments still works but is deprecated (process list, history).
Unlock: master password prompted when decrypting (never sent to server).
No Go toolchain or other runtime required for release binaries.
`)
}

type client struct {
	base   string
	apiKey string
	http   *http.Client
	state  string

	tenantID string // see entryRef
}

type downloadArtifact struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Arch     string `json:"arch"`
	URL      string `json:"url"`
}

type clientDownloads struct {
	CLI []downloadArtifact `json:"cli"`
}

func (c *client) updateCheck() error {
	info, err := c.getJSON("/api/version")
	if err != nil {
		return err
	}
	remote := str(info["version"])
	fmt.Printf("Lokal:  tvcli %s (%s) %s/%s\n", version, commit, runtime.GOOS, runtime.GOARCH)
	fmt.Printf("Server: TeamVault %s\n", remote)
	if !versioncheck.Newer(version, remote) {
		if _, ok := versioncheck.Compare(version, remote); !ok {
			fmt.Println("Update-Prüfung: Versionsvergleich für dev/unbekannte Versionen nicht möglich.")
		} else {
			fmt.Println("Update-Prüfung: aktuell.")
		}
		return nil
	}
	fmt.Printf("Update verfügbar: %s\n", remote)
	if url := c.cliDownloadURL(); url != "" {
		fmt.Printf("Download: %s\n", url)
	}
	return nil
}

func (c *client) cliDownloadURL() string {
	raw, err := c.getRaw("/api/client-downloads")
	if err != nil {
		return ""
	}
	var dl clientDownloads
	if json.Unmarshal(raw, &dl) != nil {
		return ""
	}
	for _, a := range dl.CLI {
		if a.Platform == runtime.GOOS && a.Arch == runtime.GOARCH && a.URL != "" {
			return absoluteURL(c.base, a.URL)
		}
	}
	return ""
}

func absoluteURL(base, ref string) string {
	if ref == "" {
		return ""
	}
	u, err := url.Parse(ref)
	if err == nil && u.IsAbs() {
		return ref
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(ref, "/")
}

// plainHTTP reports whether base sends data unencrypted over a network.
func plainHTTP(base string) bool {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return !strings.EqualFold(u.Hostname(), "localhost") && (ip == nil || !ip.IsLoopback())
}

func newClient(base, apiKey string) (*client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	c := &client{
		base:   strings.TrimRight(base, "/"),
		apiKey: apiKey,
		http:   &http.Client{Jar: jar, Timeout: 30 * time.Second},
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return c, nil
	}
	c.state = filepath.Join(dir, "teamvault", "cookies.json")
	if apiKey == "" { // the server would prefer the session to the key
		_ = c.loadCookies()
	}
	return c, nil
}

func (c *client) login(tenant, user, password, totp string) error {
	body := map[string]string{
		"tenant_slug": tenant, "username": user, "password": password, "totp_code": totp,
	}
	res, err := c.postJSON("/api/auth/login", body)
	if err != nil {
		return err
	}
	for _, step := range []string{"needs_password_change", "needs_totp_setup", "needs_passkey_setup"} {
		if res[step] == true {
			return fmt.Errorf("das Konto ist noch nicht fertig eingerichtet (eigenes Passwort, 2FA oder Passkey); bitte einmal im Browser anmelden: %s", c.base)
		}
	}
	return c.saveCookies()
}

func (c *client) unlockSK() ([]byte, cryptocore.Argon2Params, error) {
	keys, err := c.getJSON("/api/vault/keys")
	if err != nil {
		return nil, cryptocore.Argon2Params{}, err
	}
	var params cryptocore.Argon2Params
	if raw, ok := keys["argon2"]; ok {
		b, _ := json.Marshal(raw)
		_ = json.Unmarshal(b, &params)
	}
	if params.Time == 0 {
		paramsRaw, err := c.getJSON("/api/vault/crypto-params")
		if err != nil {
			return nil, cryptocore.Argon2Params{}, err
		}
		b, _ := json.Marshal(paramsRaw)
		_ = json.Unmarshal(b, &params)
	}
	if params.KeyLen == 0 {
		params = cryptocore.DefaultArgon2
	}
	mpw, err := readSecret("Master password: ")
	if err != nil {
		return nil, params, err
	}
	defer zero(mpw)
	salt := mustB64(str(keys["salt_b64"]))
	nonce := mustB64(str(keys["encrypted_private_key_nonce_b64"]))
	ct := mustB64(str(keys["encrypted_private_key_b64"]))
	sk, mk, err := cryptocore.UnlockIdentity(mpw, cryptocore.SealedPrivateKey{
		Salt: salt, Nonce: nonce, Ciphertext: ct, Params: params,
	})
	if mk != nil {
		zero(mk)
	}
	if err != nil {
		return nil, params, err
	}
	stored, _ := keys["kdf_params_stored"].(bool)
	if !stored {
		_, _ = c.postJSON("/api/vault/kdf-params", map[string]any{"argon2": params})
	}
	return sk, params, nil
}

func (c *client) secretsList() error {
	sk, _, err := c.unlockSK()
	if err != nil {
		return err
	}
	defer zero(sk)
	items, err := c.fetchAllSecrets()
	if err != nil {
		return err
	}
	fmt.Println("id\thas_access\tvisibility\ttitle")
	for _, it := range items {
		id := str(it["id"])
		title := id
		if it["has_access"] == true {
			if t, err := c.decryptTitle(sk, it); err == nil {
				title = t
			}
		}
		vis := str(it["visibility"])
		if vis == "" {
			vis = "private"
		}
		fmt.Println(forTerminal(os.Stdout, fmt.Sprintf("%s\t%v\t%s\t", id, it["has_access"], vis), "\t") + forTerminal(os.Stdout, title, ""))
	}
	return nil
}

func (c *client) fetchAllSecrets() ([]map[string]any, error) {
	const pageSize = 200
	var all []map[string]any
	for offset := 0; ; offset += pageSize {
		raw, err := c.getRaw(fmt.Sprintf("/api/secrets?limit=%d&offset=%d", pageSize, offset))
		if err != nil {
			return nil, err
		}
		var page struct {
			Items []map[string]any `json:"items"`
			Total int              `json:"total"`
		}
		if err := json.Unmarshal(raw, &page); err == nil && page.Items != nil {
			all = append(all, page.Items...)
			if len(all) >= page.Total || len(page.Items) == 0 {
				return all, nil
			}
			continue
		}
		var legacy []map[string]any
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return nil, err
		}
		return legacy, nil
	}
}

func (c *client) secretsGet(id string) error {
	sk, _, err := c.unlockSK()
	if err != nil {
		return err
	}
	defer zero(sk)
	det, err := c.getJSON("/api/secrets/" + url.PathEscape(id))
	if err != nil {
		return err
	}
	titlePT, bodyPT, dk, err := c.openEntry(id, det, sk)
	if err != nil {
		return err
	}
	zero(dk)
	fmt.Printf("title: %s\n", forTerminal(os.Stdout, string(titlePT), ""))
	var pretty any
	if err := json.Unmarshal(bodyPT, &pretty); err == nil {
		var out strings.Builder
		enc := json.NewEncoder(&out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(pretty)
		fmt.Print(forTerminal(os.Stdout, out.String(), "\n"))
	} else {
		fmt.Printf("%s\n", forTerminal(os.Stdout, string(bodyPT), "\n\t"))
	}
	return nil
}

type secretCreateOpts struct {
	Title, Username, Password string
	URLs                      []string
	Notes, TOTP               string
	Tags                      []string
	Favorite                  bool
	Folder                    string
	Visibility                string
	ShareUsers, ShareGroups   []string
	AcceptKeys                bool
	SSHPrivate, SSHPublic     string
	S3Access, S3Secret        string
	Cert                      string
	Extra                     []map[string]string
}

type secretFlagInput struct {
	title, username, password  string
	urlsFlag                   string
	urlFlags                   stringSlice
	notes, totp, tags          string
	favorite                   bool
	folder, visibility         string
	shareUsers, shareGroups    stringSlice
	acceptKeys                 bool
	sshPriv, sshPrivFile       string
	sshPub, sshPubFile         string
	s3Access, s3Secret         string
	cert, certFile             string
	extraFlags, extraFileFlags stringSlice
	provided                   map[string]bool
}

func secretOptsFromFlags(in secretFlagInput, promptPassword bool) (secretCreateOpts, error) {
	pw := in.password
	if promptPassword && pw == "" && !in.provided["password"] {
		b, err := readSecret("Secret password: ")
		if err != nil {
			return secretCreateOpts{}, err
		}
		pw = string(b)
		zero(b)
	}
	opts := secretCreateOpts{
		Title: in.title, Username: in.username, Password: pw,
		URLs:  append(splitSemi(in.urlsFlag), []string(in.urlFlags)...),
		Notes: in.notes, TOTP: in.totp, Tags: splitComma(in.tags),
		Favorite: in.favorite, Folder: in.folder,
		Visibility: strings.TrimSpace(in.visibility),
		ShareUsers: []string(in.shareUsers), ShareGroups: []string(in.shareGroups), AcceptKeys: in.acceptKeys,
		S3Access: in.s3Access, S3Secret: in.s3Secret,
	}
	var err error
	if opts.SSHPrivate, err = valueOrFile(in.sshPriv, in.sshPrivFile); err != nil {
		return secretCreateOpts{}, err
	}
	if opts.SSHPublic, err = valueOrFile(in.sshPub, in.sshPubFile); err != nil {
		return secretCreateOpts{}, err
	}
	if opts.Cert, err = valueOrFile(in.cert, in.certFile); err != nil {
		return secretCreateOpts{}, err
	}
	for _, e := range in.extraFlags {
		ex, err := parseExtraFlag(e, false)
		if err != nil {
			return secretCreateOpts{}, err
		}
		opts.Extra = append(opts.Extra, ex)
	}
	for _, e := range in.extraFileFlags {
		ex, err := parseExtraFlag(e, true)
		if err != nil {
			return secretCreateOpts{}, err
		}
		opts.Extra = append(opts.Extra, ex)
	}
	if opts.Visibility == "" {
		opts.Visibility = "private"
	}
	return opts, nil
}

func buildSecretPayload(opts secretCreateOpts) (map[string]any, error) {
	extra := append([]map[string]string{}, opts.Extra...)
	push := func(typ, label, value string) {
		if value == "" {
			return
		}
		extra = append(extra, map[string]string{
			"id": fmt.Sprintf("x_%s_%d", typ, len(extra)), "type": typ, "label": label, "value": value,
		})
	}
	push("ssh_private_key", "SSH Private Key", opts.SSHPrivate)
	push("ssh_public_key", "SSH Public Key", opts.SSHPublic)
	push("s3_access_key", "S3 Access Key", opts.S3Access)
	push("s3_secret_key", "S3 Secret Key", opts.S3Secret)
	push("certificate", "Zertifikat", opts.Cert)
	payloadObj := map[string]any{
		"username":  opts.Username,
		"password":  opts.Password,
		"urls":      opts.URLs,
		"notes":     opts.Notes,
		"totp_seed": opts.TOTP,
		"tags":      opts.Tags,
		"favorite":  opts.Favorite,
		"extra":     extra,
	}
	if len(opts.URLs) == 0 {
		payloadObj["urls"] = []string{}
	}
	if opts.Tags == nil {
		payloadObj["tags"] = []string{}
	}
	return payloadObj, nil
}

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func splitSemi(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ";")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitComma(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func valueOrFile(text, path string) (string, error) {
	if path != "" {
		return readInput(path, "Value", false)
	}
	return text, nil
}

func parseExtraFlag(spec string, fromFile bool) (map[string]string, error) {
	// type=label:value  or type=label:path
	eq := strings.IndexByte(spec, '=')
	if eq <= 0 {
		return nil, fmt.Errorf("extra flag must be type=label:value, got %q", spec)
	}
	typ := strings.TrimSpace(spec[:eq])
	rest := spec[eq+1:]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return nil, fmt.Errorf("extra flag must be type=label:value, got %q", spec)
	}
	label := strings.TrimSpace(rest[:colon])
	val := rest[colon+1:]
	if fromFile {
		var err error
		if val, err = readInput(val, label, false); err != nil {
			return nil, err
		}
	}
	if typ == "" {
		typ = "text"
	}
	if label == "" {
		label = typ
	}
	return map[string]string{"id": fmt.Sprintf("x_%d", len(val)+len(label)), "type": typ, "label": label, "value": val}, nil
}

func (c *client) secretsCreate(opts secretCreateOpts) error {
	sk, _, err := c.unlockSK()
	if err != nil {
		return err
	}
	defer zero(sk)
	me, err := c.getJSON("/api/me")
	if err != nil {
		return err
	}
	meID := str(me["user_id"])
	if v, _ := me["entry_format"].(float64); v < 2 {
		return fmt.Errorf("der Server ist zu alt für diese tvcli-Version, bitte zuerst den Server aktualisieren")
	}
	mePub, err := cryptocore.PublicKey(sk)
	if err != nil {
		return err
	}
	dk, err := cryptocore.GenerateDataKey()
	if err != nil {
		return err
	}
	defer zero(dk)
	const kv uint32 = 1
	id, err := cryptocore.NewSecretID()
	if err != nil {
		return err
	}
	payloadObj, err := buildSecretPayload(opts)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		return err
	}
	titleCT, bodyCT, err := cryptocore.SealEntry([]byte(opts.Title), payload, dk, cryptocore.EntryRef{TenantID: str(me["tenant_id"]), SecretID: id, KeyVersion: kv})
	if err != nil {
		return err
	}
	envelopes, shareUserIDs, shareGroupIDs, err := c.buildShareEnvelopes(dk, kv, meID, b64(mePub), opts)
	if err != nil {
		return err
	}
	body := map[string]any{
		"id":                   id,
		"title_ciphertext_b64": b64(titleCT.Ciphertext),
		"title_nonce_b64":      b64(titleCT.Nonce),
		"ciphertext_b64":       b64(bodyCT.Ciphertext),
		"nonce_b64":            b64(bodyCT.Nonce),
		"key_version":          kv,
		"envelopes":            envelopes,
	}
	if opts.Folder != "" {
		body["collection_id"] = opts.Folder
	}
	vis := strings.TrimSpace(opts.Visibility)
	if vis == "" {
		vis = "private"
	}
	if vis == "shared" || len(shareUserIDs)+len(shareGroupIDs) > 0 {
		if len(shareUserIDs)+len(shareGroupIDs) == 0 {
			return fmt.Errorf("shared secrets require -share-user and/or -share-group")
		}
		body["visibility"] = "shared"
		if len(shareUserIDs) > 0 {
			body["share_user_ids"] = shareUserIDs
		}
		if len(shareGroupIDs) > 0 {
			body["share_group_ids"] = shareGroupIDs
		}
	} else {
		body["visibility"] = "private"
	}
	_, err = c.postJSON("/api/secrets", body)
	return err
}

func (c *client) secretsUpdate(id string, in secretFlagInput) error {
	if len(in.provided) == 0 || (len(in.provided) == 1 && in.provided["id"]) {
		return fmt.Errorf("update requires at least one field flag")
	}
	sk, _, err := c.unlockSK()
	if err != nil {
		return err
	}
	defer zero(sk)
	det, err := c.getJSON("/api/secrets/" + url.PathEscape(id))
	if err != nil {
		return err
	}
	titlePT, bodyPT, dk, err := c.openEntry(id, det, sk)
	if err != nil {
		return err
	}
	defer zero(dk)
	title := string(titlePT)
	if in.provided["title"] {
		title = in.title
		if title == "" {
			return fmt.Errorf("title cannot be empty")
		}
	}
	var existing map[string]any
	if err := json.Unmarshal(bodyPT, &existing); err != nil {
		return err
	}
	if in.provided["username"] {
		existing["username"] = in.username
	}
	if in.provided["password"] {
		existing["password"] = in.password
	}
	if in.provided["urls"] || in.provided["url"] {
		existing["urls"] = append(splitSemi(in.urlsFlag), []string(in.urlFlags)...)
	}
	if in.provided["notes"] {
		existing["notes"] = in.notes
	}
	if in.provided["totp"] {
		existing["totp_seed"] = in.totp
	}
	if in.provided["tags"] {
		existing["tags"] = splitComma(in.tags)
	}
	if in.provided["favorite"] {
		existing["favorite"] = in.favorite
	}
	if in.provided["ssh-private"] || in.provided["ssh-private-file"] ||
		in.provided["ssh-public"] || in.provided["ssh-public-file"] ||
		in.provided["s3-access"] || in.provided["s3-secret"] ||
		in.provided["cert"] || in.provided["cert-file"] ||
		in.provided["extra"] || in.provided["extra-file"] {
		opts, err := secretOptsFromFlags(in, false)
		if err != nil {
			return err
		}
		merged, err := buildSecretPayload(opts)
		if err != nil {
			return err
		}
		existing["extra"] = patchExtraFields(existing["extra"], merged["extra"], in)
	}
	payload, err := json.Marshal(existing)
	if err != nil {
		return err
	}
	ref, err := c.entryRef(id, det["key_version"])
	if err != nil {
		return err
	}
	titleCT, bodyCT, err := cryptocore.SealEntry([]byte(title), payload, dk, ref)
	if err != nil {
		return err
	}
	_, err = c.putJSON("/api/secrets/"+url.PathEscape(id), map[string]any{
		"title_ciphertext_b64": b64(titleCT.Ciphertext),
		"title_nonce_b64":      b64(titleCT.Nonce),
		"ciphertext_b64":       b64(bodyCT.Ciphertext),
		"nonce_b64":            b64(bodyCT.Nonce),
		"key_version":          ref.KeyVersion,
		"base_revision":        str(det["revision"]),
	})
	return err
}

func patchExtraFields(existing any, patch any, in secretFlagInput) []map[string]string {
	cur := decodeExtra(existing)
	add := decodeExtra(patch)
	types := map[string]bool{}
	if in.provided["extra"] || in.provided["extra-file"] {
		return add
	}
	if in.provided["ssh-private"] || in.provided["ssh-private-file"] {
		types["ssh_private_key"] = true
	}
	if in.provided["ssh-public"] || in.provided["ssh-public-file"] {
		types["ssh_public_key"] = true
	}
	if in.provided["s3-access"] {
		types["s3_access_key"] = true
	}
	if in.provided["s3-secret"] {
		types["s3_secret_key"] = true
	}
	if in.provided["cert"] || in.provided["cert-file"] {
		types["certificate"] = true
	}
	out := make([]map[string]string, 0, len(cur)+len(add))
	for _, e := range cur {
		if !types[e["type"]] {
			out = append(out, e)
		}
	}
	for _, e := range add {
		if types[e["type"]] {
			out = append(out, e)
		}
	}
	return out
}

func decodeExtra(v any) []map[string]string {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out []map[string]string
	_ = json.Unmarshal(b, &out)
	return out
}

// entryRef names the place of a secret its ciphertext is bound to.
func (c *client) entryRef(id string, keyVersion any) (cryptocore.EntryRef, error) {
	if c.tenantID == "" {
		me, err := c.getJSON("/api/me")
		if err != nil {
			return cryptocore.EntryRef{}, err
		}
		c.tenantID = str(me["tenant_id"])
	}
	kv, ok := keyVersion.(float64)
	if !ok {
		kv = 1
	}
	return cryptocore.EntryRef{TenantID: c.tenantID, SecretID: id, KeyVersion: uint32(kv)}, nil
}

func openDK(det map[string]any, sk []byte) ([]byte, error) {
	env, ok := det["envelope"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no envelope")
	}
	return cryptocore.OpenDataKeyEnvelope(cryptocore.Envelope{
		EphemeralPub: mustB64(str(env["ephemeral_pub_b64"])),
		Nonce:        mustB64(str(env["nonce_b64"])),
		Ciphertext:   mustB64(str(env["wrapped_dk_b64"])),
	}, sk)
}

func titleOf(m map[string]any) cryptocore.Ciphertext {
	return cryptocore.Ciphertext{Nonce: mustB64(str(m["title_nonce_b64"])), Ciphertext: mustB64(str(m["title_ciphertext_b64"]))}
}

// openEntry decrypts the secret that was requested as id. The caller wipes dk.
func (c *client) openEntry(id string, det map[string]any, sk []byte) (title, body, dk []byte, err error) {
	ref, err := c.entryRef(id, det["key_version"])
	if err != nil {
		return nil, nil, nil, err
	}
	if dk, err = openDK(det, sk); err != nil {
		return nil, nil, nil, err
	}
	title, body, err = cryptocore.OpenEntry(titleOf(det), cryptocore.Ciphertext{
		Nonce: mustB64(str(det["nonce_b64"])), Ciphertext: mustB64(str(det["ciphertext_b64"])),
	}, dk, ref)
	if err != nil {
		zero(dk)
		return nil, nil, nil, err
	}
	return title, body, dk, nil
}

func appendShareEnvelope(envelopes []map[string]any, seen map[string]bool, uid, pub string, dk []byte, kv uint32) ([]map[string]any, error) {
	if uid == "" || seen[uid] || pub == "" {
		return envelopes, nil
	}
	env, err := cryptocore.SealDataKeyForRecipient(dk, mustB64(pub), kv)
	if err != nil {
		return envelopes, err
	}
	envelopes = append(envelopes, map[string]any{
		"user_id": uid, "key_version": kv,
		"wrapped_dk_b64": b64(env.Ciphertext), "ephemeral_pub_b64": b64(env.EphemeralPub), "nonce_b64": b64(env.Nonce),
	})
	seen[uid] = true
	return envelopes, nil
}

// checkRecipients stops before data is encrypted for keys nobody has vouched for.
func (c *client) checkRecipients(keys []keydir.Key, accept bool) error {
	if len(keys) == 0 {
		return nil
	}
	if c.state == "" {
		return fmt.Errorf("ohne Konfigurationsordner können bestätigte Schlüssel nicht gespeichert werden, Teilen ist nicht möglich")
	}
	det, err := c.getJSON("/api/vault/directory")
	if err != nil {
		return err
	}
	me, err := c.getJSON("/api/me")
	if err != nil {
		return err
	}
	signed := keydir.Directory{TenantID: str(me["tenant_id"]), PublicKeyB64: str(det["public_key_b64"]), Signatures: map[string]string{}}
	if m, ok := det["signatures"].(map[string]any); ok {
		for id, sig := range m {
			signed.Signatures[id] = str(sig)
		}
	}
	known := keydir.Open(filepath.Join(filepath.Dir(c.state), "known-keys.json"))
	scope := c.base + "|" + signed.TenantID
	err = known.Check(scope, signed, keys)
	var open *keydir.UnconfirmedError
	if !errors.As(err, &open) {
		return err
	}
	if accept {
		return known.Accept(scope, open.Keys)
	}
	return fmt.Errorf("%w\n\nStimmt alles, den Befehl mit -accept-changed-keys wiederholen", err)
}

func (c *client) buildShareEnvelopes(dk []byte, kv uint32, meID, mePub string, opts secretCreateOpts) ([]map[string]any, []string, []string, error) {
	seen := map[string]bool{}
	var envelopes []map[string]any
	var recipients []keydir.Key
	add := func(uid, username, pub string) error {
		if uid != meID && !seen[uid] {
			recipients = append(recipients, keydir.Key{UserID: uid, Username: username, PublicKeyB64: pub})
		}
		var err error
		envelopes, err = appendShareEnvelope(envelopes, seen, uid, pub, dk, kv)
		return err
	}
	if err := add(meID, "", mePub); err != nil {
		return nil, nil, nil, err
	}
	vis := strings.TrimSpace(opts.Visibility)
	shareUsers := opts.ShareUsers
	shareGroups := opts.ShareGroups
	if vis != "shared" && len(shareUsers)+len(shareGroups) == 0 {
		return envelopes, nil, nil, nil
	}
	pkByUser, nameByUser := map[string]string{}, map[string]string{}
	rawPKs, err := c.getRaw("/api/users/public-keys")
	if err != nil {
		return nil, nil, nil, err
	}
	var pks []map[string]any
	if err := json.Unmarshal(rawPKs, &pks); err != nil {
		return nil, nil, nil, err
	}
	for _, row := range pks {
		pkByUser[str(row["user_id"])] = str(row["public_key_b64"])
		nameByUser[str(row["user_id"])] = str(row["username"])
	}
	var shareUserIDs []string
	for _, uid := range shareUsers {
		uid = strings.TrimSpace(uid)
		if uid == "" || uid == meID {
			continue
		}
		pub := pkByUser[uid]
		if pub == "" {
			return nil, nil, nil, fmt.Errorf("share-user %q: no public key (not onboarded?)", uid)
		}
		if err := add(uid, nameByUser[uid], pub); err != nil {
			return nil, nil, nil, err
		}
		shareUserIDs = append(shareUserIDs, uid)
	}
	var shareGroupIDs []string
	for _, gid := range shareGroups {
		gid = strings.TrimSpace(gid)
		if gid == "" {
			continue
		}
		raw, err := c.getRaw("/api/groups/" + url.PathEscape(gid) + "/member-keys")
		if err != nil {
			return nil, nil, nil, err
		}
		var members []map[string]any
		if err := json.Unmarshal(raw, &members); err != nil {
			return nil, nil, nil, err
		}
		for _, m := range members {
			if err := add(str(m["user_id"]), str(m["username"]), str(m["public_key_b64"])); err != nil {
				return nil, nil, nil, err
			}
		}
		shareGroupIDs = append(shareGroupIDs, gid)
	}
	// Nothing has been sent yet.
	if err := c.checkRecipients(recipients, opts.AcceptKeys); err != nil {
		return nil, nil, nil, err
	}
	return envelopes, shareUserIDs, shareGroupIDs, nil
}

func (c *client) decryptTitle(sk []byte, it map[string]any) (string, error) {
	det, err := c.getJSON("/api/secrets/" + url.PathEscape(str(it["id"])))
	if err != nil {
		return "", err
	}
	dk, err := openDK(det, sk)
	if err != nil {
		return "", err
	}
	defer zero(dk)
	ref, err := c.entryRef(str(it["id"]), it["key_version"])
	if err != nil {
		return "", err
	}
	pt, err := cryptocore.OpenEntryTitle(titleOf(it), dk, ref)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func (c *client) do(method, path string, body any) (*http.Response, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-TeamVault-Client", "cli/"+version)
	if method != http.MethodGet { // the server requires it with a session cookie
		req.Header.Set("Origin", req.URL.Scheme+"://"+req.URL.Host)
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	res, err := c.http.Do(req)
	if err == nil && res.StatusCode == http.StatusUpgradeRequired {
		defer res.Body.Close()
		return nil, c.outdatedError(res.Body)
	}
	return res, err
}

// outdatedError explains that the server no longer accepts this version.
func (c *client) outdatedError(body io.Reader) error {
	var m map[string]any
	_ = json.NewDecoder(io.LimitReader(body, 1<<16)).Decode(&m)
	msg := fmt.Sprintf("tvcli %s ist veraltet und wird vom Server nicht mehr zugelassen. Benötigt wird mindestens Version %s.",
		version, str(m["min_client_version"]))
	if url := c.cliDownloadURL(); url != "" {
		msg += " Download: " + url
	}
	return errors.New(msg)
}

func (c *client) postJSON(path string, body any) (map[string]any, error) {
	res, err := c.do(http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	if res.StatusCode >= 300 {
		return m, fmt.Errorf("%s: %v", res.Status, m["error"])
	}
	_ = c.saveCookies()
	return m, nil
}

func (c *client) putJSON(path string, body any) (map[string]any, error) {
	res, err := c.do(http.MethodPut, path, body)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	if res.StatusCode >= 300 {
		return m, fmt.Errorf("%s: %v", res.Status, m["error"])
	}
	_ = c.saveCookies()
	return m, nil
}

func (c *client) getJSON(path string) (map[string]any, error) {
	raw, err := c.getRaw(path)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func (c *client) getRaw(path string) ([]byte, error) {
	res, err := c.do(http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 300 {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return nil, fmt.Errorf("%s: %v", res.Status, m["error"])
	}
	return b, nil
}

func readSecret(prompt string) ([]byte, error) {
	in, done, err := openTerminal()
	if err != nil {
		return nil, err
	}
	defer done()
	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(os.Stderr)
	return pw, err
}

func readOptional(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	s, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(s), err
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func fatal(err error) {
	fmt.Fprintln(os.Stderr, forTerminal(os.Stderr, err.Error(), "\n\t"))
	os.Exit(1)
}
func str(v any) string {
	s, _ := v.(string)
	return s
}
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func mustB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func escrowSplit(k, n int, inPath string) error {
	var secret []byte
	var err error
	if inPath != "" {
		secret, err = os.ReadFile(inPath)
		if err != nil {
			return err
		}
		secret = bytes.TrimSpace(secret)
		if decoded, err := base64.StdEncoding.DecodeString(string(secret)); err == nil && len(decoded) == 32 {
			secret = decoded
		}
	} else {
		fmt.Fprintln(os.Stderr, "Paste escrow private key (base64), then EOF:")
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		secret, err = base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			return err
		}
	}
	if len(secret) != 32 {
		return fmt.Errorf("escrow secret must be 32 bytes, got %d", len(secret))
	}
	shares, err := shamir.Split(secret, n, k)
	zero(secret)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Shamir %d-of-%d shares (store separately; never on server):\n", k, n)
	for i, sh := range shares {
		fmt.Printf("share_%d=%s\n", i+1, hex.EncodeToString(sh))
	}
	return nil
}

func escrowCombine(paths []string) error {
	if len(paths) < 2 {
		return fmt.Errorf("need at least 2 share files or hex args")
	}
	var parts [][]byte
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			// treat as hex string
			warnSecretArg(os.Stderr, "escrow-combine", "eine Datei je Share")
			b, err = hex.DecodeString(strings.TrimSpace(p))
			if err != nil {
				return err
			}
		} else {
			b = bytes.TrimSpace(b)
			if bytes.HasPrefix(b, []byte("share_")) { // line printed by escrow-split
				_, b, _ = bytes.Cut(b, []byte("="))
			}
			if decoded, err := hex.DecodeString(string(b)); err == nil {
				b = decoded
			}
		}
		parts = append(parts, b)
	}
	secret, err := shamir.Combine(parts)
	if err != nil {
		return err
	}
	defer zero(secret)
	fmt.Println(base64.StdEncoding.EncodeToString(secret))
	return nil
}
