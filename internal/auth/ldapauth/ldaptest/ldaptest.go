// Package ldaptest is a minimal LDAP server for tests.
package ldaptest

import (
	"crypto/tls"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
)

// Server accepts every bind except password "wrong" and answers searches
// from Entries (login name -> directory entry). A DN listed in Passwords
// accepts only its own password.
type Server struct {
	mu      sync.Mutex
	binds   []string
	l       net.Listener
	Entries map[string]ldapauth.DirectoryUser
	Port    int

	Passwords map[string]string
	// SizeLimited ends every search with "size limit exceeded", as directories
	// do when more entries match than the client asked for.
	SizeLimited bool
	// OnSearch runs before a search is answered. Set it before the first request.
	OnSearch func()
	// TLS is offered with StartTLS. Set it before the first request.
	TLS *tls.Config
}

func New(t *testing.T, entries map[string]ldapauth.DirectoryUser) *Server {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	f := &Server{l: l, Entries: entries, Port: l.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func octets(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

func (f *Server) serve(c net.Conn) {
	defer c.Close()
	reply := func(id any, tag ber.Tag, children ...*ber.Packet) {
		msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
		op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
		for _, ch := range children {
			op.AppendChild(ch)
		}
		msg.AppendChild(op)
		_, _ = c.Write(msg.Bytes())
	}
	result := func(code int) []*ber.Packet {
		return []*ber.Packet{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""), octets(""), octets("")}
	}
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, op := p.Children[0].Value, p.Children[1]
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			dn, _ := op.Children[1].Value.(string)
			pw := op.Children[2].Data.String()
			f.mu.Lock()
			f.binds = append(f.binds, dn+"|"+pw)
			f.mu.Unlock()
			code := 0
			if want, ok := f.Passwords[dn]; pw == "wrong" || ok && pw != want {
				code = ldap.LDAPResultInvalidCredentials
			}
			reply(id, ldap.ApplicationBindResponse, result(code)...)
		case ldap.ApplicationSearchRequest:
			if f.OnSearch != nil {
				f.OnSearch()
			}
			filter, _ := ldap.DecompileFilter(op.Children[6])
			for name, e := range f.Entries {
				if !regexp.MustCompile(`(?i)\([a-z]+=`+regexp.QuoteMeta(name)+`\)`).MatchString(filter) &&
					!strings.Contains(strings.ToLower(filter), "*"+strings.ToLower(name)+"*") {
					continue
				}
				attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				attr.AppendChild(octets("sAMAccountName"))
				vals := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
				vals.AppendChild(octets(e.Username))
				attr.AppendChild(vals)
				attrs.AppendChild(attr)
				reply(id, ldap.ApplicationSearchResultEntry, octets(e.DN), attrs)
				break
			}
			code := 0
			if f.SizeLimited {
				code = ldap.LDAPResultSizeLimitExceeded
			}
			reply(id, ldap.ApplicationSearchResultDone, result(code)...)
		case ldap.ApplicationExtendedRequest:
			if f.TLS == nil {
				reply(id, ldap.ApplicationExtendedResponse, result(ldap.LDAPResultProtocolError)...)
				continue
			}
			reply(id, ldap.ApplicationExtendedResponse, result(0)...)
			c = tls.Server(c, f.TLS)
		default:
			return
		}
	}
}

// SawPassword reports whether any bind used this password.
func (f *Server) SawPassword(pw string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.binds, func(b string) bool { return strings.HasSuffix(b, "|"+pw) })
}

// Close makes the directory unreachable for new connections.
func (f *Server) Close() { _ = f.l.Close() }
