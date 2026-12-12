package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func example() message {
	return message{"smtp.example.com", "465", "sender@example.com", "test-only", "lin@example.com", "林夏，请查收", "你好，林夏！\n座位 A12"}
}
func TestRestrictions(t *testing.T) {
	m := example()
	if !m.valid() {
		t.Fatal("invalid example")
	}
	m.Subject += "\r\nBcc: someone@example.com"
	if m.valid() {
		t.Fatal("header injection")
	}
	m = example()
	m.To += ", b@example.com"
	if m.valid() {
		t.Fatal("multiple recipients")
	}
	m = example()
	m.Port = "25"
	if m.valid() {
		t.Fatal("plaintext")
	}
}
func TestSession(t *testing.T) {
	a := "127.0.0.1:35122"
	calls := 0
	h := handler(a, "test-session", func(m message) result { calls++; return result{OK: true} })
	for _, v := range []struct {
		origin, session string
		code            int
	}{{"https://other.test", "test-session", 403}, {"http://" + a, "", 403}, {"http://" + a, "test-session", 200}} {
		data, _ := json.Marshal(example())
		r := httptest.NewRequest("POST", "http://"+a+"/send", strings.NewReader(string(data)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", v.origin)
		r.Header.Set("X-Session", v.session)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != v.code {
			t.Fatalf("unexpected %d", w.Code)
		}
	}
	if calls != 1 {
		t.Fatal("bad session guard")
	}
}

// An in-memory, TLS-protected SMTP peer. No message leaves the test.
func TestSMTP(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	defer cert.Close()
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	for _, tc := range []struct {
		port, method string
		lost         bool
	}{{"465", "PLAIN", false}, {"587", "LOGIN", false}, {"465", "LOGIN", true}} {
		m := example()
		m.Port = tc.port
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(4 * time.Second))
		b.SetDeadline(time.Now().Add(4 * time.Second))
		ch := make(chan string, 1)
		go func() {
			defer b.Close()
			if m.Port == "465" {
				b = tls.Server(b, cert.TLS)
			}
			in := bufio.NewReader(b)
			out := func(s string) { fmt.Fprint(b, s+"\r\n") }
			read := func() string { v, _ := in.ReadString('\n'); return strings.TrimSpace(v) }
			out("220 ready")
			if !strings.HasPrefix(read(), "EHLO ") {
				return
			}
			if m.Port == "587" {
				out("250-peer\r\n250 STARTTLS")
				if read() != "STARTTLS" {
					return
				}
				out("220 TLS")
				b = tls.Server(b, cert.TLS)
				in = bufio.NewReader(b)
				if !strings.HasPrefix(read(), "EHLO ") {
					return
				}
			}
			out("250-peer\r\n250 AUTH " + tc.method)
			enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
			if tc.method == "PLAIN" {
				if read() != "AUTH PLAIN "+enc("\x00"+m.From+"\x00"+m.Password) {
					return
				}
			} else {
				if read() != "AUTH LOGIN" {
					return
				}
				out("334 " + enc("Username:"))
				if read() != enc(m.From) {
					return
				}
				out("334 " + enc("Password:"))
				if read() != enc(m.Password) {
					return
				}
			}
			out("235 ok")
			if read() != "MAIL FROM:<"+m.From+">" {
				return
			}
			out("250 ok")
			if read() != "RCPT TO:<"+m.To+">" {
				return
			}
			out("250 ok")
			if read() != "DATA" {
				return
			}
			out("354 send")
			var raw strings.Builder
			for {
				line, err := in.ReadString('\n')
				if err != nil {
					return
				}
				if line == ".\r\n" {
					break
				}
				raw.WriteString(line)
			}
			ch <- raw.String()
			if tc.lost {
				b.SetDeadline(time.Now())
				return
			}
			out("250 ok")
			if read() == "QUIT" {
				out("221 bye")
			}
		}()
		res := exchange(m, a, &tls.Config{ServerName: "127.0.0.1", RootCAs: pool, MinVersion: tls.VersionTLS12})
		a.Close()
		if res.OK == tc.lost || res.Uncertain != tc.lost {
			t.Fatalf("%+v %+v", tc, res)
		}
		got, err := mail.ReadMessage(strings.NewReader(<-ch))
		if err != nil {
			t.Fatal(err)
		}
		title, _ := new(mime.WordDecoder).DecodeHeader(got.Header.Get("Subject"))
		body, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, got.Body))
		if got.Header.Get("To") != m.To || title != m.Subject || strings.ReplaceAll(string(body), "\r\n", "\n") != m.Body {
			t.Fatal("bad contents")
		}
	}
}
