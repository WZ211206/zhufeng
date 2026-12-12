// 逐封 serves the embedded editor only on a random loopback port.
// Only the local editor gets the session key. No credentials or message logs are written.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

//go:embed index.html
var editor []byte

type message struct{ Host, Port, From, Password, To, Subject, Body string }
type result struct {
	OK        bool   `json:"ok"`
	Uncertain bool   `json:"uncertain"`
	Message   string `json:"message"`
}

func reject(s string) result { return result{Message: s} }
func random(n int) string {
	v := make([]byte, n)
	if _, e := rand.Read(v); e != nil {
		panic(e)
	}
	return hex.EncodeToString(v)
}
func address(s string) bool {
	a, e := mail.ParseAddress(s)
	return len(s) < 255 && e == nil && a.Address == s && !strings.ContainsAny(s, "\r\n\x00,;<> ")
}

var serverName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,63}$`)

func (m message) valid() bool {
	return serverName.MatchString(m.Host) && len(m.Host) < 254 && (m.Port == "465" || m.Port == "587") && address(m.From) && address(m.To) && m.Password != "" && len(m.Password) < 1025 && strings.TrimSpace(m.Subject) != "" && !strings.ContainsAny(m.Subject, "\r\n\x00") && len(m.Subject) <= 700 && strings.TrimSpace(m.Body) != "" && len(m.Body) <= 130000
}
func (m message) wire() []byte {
	var b bytes.Buffer
	domain := strings.Split(m.From, "@")[1]
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nSubject: %s\r\n", m.From, m.To, time.Now().Format(time.RFC1123Z), random(15), domain, mime.BEncoding.Encode("UTF-8", m.Subject))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	raw := strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n", "\r\n")
	s := base64.StdEncoding.EncodeToString([]byte(raw))
	for len(s) > 0 {
		n := min(76, len(s))
		b.WriteString(s[:n] + "\r\n")
		s = s[n:]
	}
	return b.Bytes()
}

// Some providers advertise LOGIN without PLAIN.
type login struct {
	user, pass string
	step       int
}

func (l *login) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("TLS required")
	}
	return "LOGIN", nil, nil
}
func (l *login) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	l.step++
	switch l.step {
	case 1:
		return []byte(l.user), nil
	case 2:
		return []byte(l.pass), nil
	}
	return nil, errors.New("unexpected challenge")
}
func submit(m message) result {
	if !m.valid() {
		return reject("请检查发件地址、服务器、授权码与邮件内容。")
	}
	c, e := net.DialTimeout("tcp", net.JoinHostPort(m.Host, m.Port), 12*time.Second)
	if e != nil {
		return reject("无法连接，请检查服务器地址、网络和端口。")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(40 * time.Second))
	return exchange(m, c, &tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12})
}
func exchange(m message, c net.Conn, cfg *tls.Config) result {
	if m.Port == "465" {
		c = tls.Client(c, cfg)
	}
	s, e := smtp.NewClient(c, m.Host)
	if e != nil {
		return reject("邮件服务器连接失败，请核对域名、证书和端口。")
	}
	defer s.Close()
	if e = s.Hello("localhost"); e != nil {
		return reject("邮件服务器拒绝连接。")
	}
	if m.Port == "587" {
		if ok, _ := s.Extension("STARTTLS"); !ok || s.StartTLS(cfg) != nil {
			return reject("无法建立加密连接，未提交授权码。")
		}
	}
	if t, ok := s.TLSConnectionState(); !ok || !t.HandshakeComplete {
		return reject("无法确认加密连接。")
	}
	ok, methods := s.Extension("AUTH")
	if !ok {
		return reject("服务器未启用 SMTP 认证。")
	}
	var auth smtp.Auth
	for _, method := range strings.Fields(strings.ToUpper(methods)) {
		if method == "PLAIN" {
			auth = smtp.PlainAuth("", m.From, m.Password, m.Host)
			break
		}
		if method == "LOGIN" {
			auth = &login{user: m.From, pass: m.Password}
		}
	}
	if auth == nil {
		return reject("当前邮箱不支持授权码登录，请查看管理员的认证要求。")
	}
	if s.Auth(auth) != nil {
		return reject("登录失败，请检查是否开启 SMTP 服务并使用有效授权码。")
	}
	if s.Mail(m.From) != nil {
		return reject("服务器拒绝发件地址。")
	}
	if s.Rcpt(m.To) != nil {
		return reject("服务器拒绝收件地址，请检查名单或发送限额。")
	}
	w, e := s.Data()
	if e != nil {
		return reject("服务器暂不接受邮件，请检查发送限额。")
	}
	if _, e = w.Write(m.wire()); e == nil {
		e = w.Close()
	}
	if e != nil {
		var te *textproto.Error
		if errors.As(e, &te) {
			return reject(fmt.Sprintf("服务器拒收（%d），请核对内容或额度。", te.Code))
		}
		return result{Uncertain: true, Message: "提交期间连接中断"}
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	s.Quit()
	return result{OK: true}
}
func handler(addr, session string, send func(message) result) http.Handler {
	page := bytes.Replace(editor, []byte("__LOCAL_SESSION__"), []byte(session), 1)
	busy := make(chan bool, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Host != addr {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/" && r.Method == "GET" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
			return
		}
		if r.URL.Path != "/send" || r.Method != "POST" || r.Header.Get("Origin") != "http://"+addr || r.Header.Get("X-Session") != session || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(403)
			return
		}
		select {
		case busy <- true:
			defer func() { <-busy }()
		default:
			w.WriteHeader(409)
			return
		}
		var m message
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 300000))
		dec.DisallowUnknownFields()
		if dec.Decode(&m) != nil || dec.Decode(&struct{}{}) != io.EOF || !m.valid() {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(send(m))
	})
}
func main() {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		fmt.Println("启动失败", e)
		return
	}
	addr := l.Addr().String()
	url := "http://" + addr + "/"
	fmt.Println("逐封 · 本机发送助手\n浏览器未自动打开时，请访问", url, "\n使用期间请保持窗口开启，结束后按 Ctrl+C 退出。")
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	go cmd.Run()
	srv := http.Server{Handler: handler(addr, random(32), submit), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 12 * time.Second, IdleTimeout: 60 * time.Second, WriteTimeout: 75 * time.Second}
	if e = srv.Serve(l); e != nil {
		fmt.Println(e)
	}
}
