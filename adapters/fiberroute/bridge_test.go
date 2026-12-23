package fiberroute

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"
)

// The samples attack adaptor.FiberApp in memory. That is only right as long as it behaves
// like a real server: for cookies, Origin, Host, redirects and several Set-Cookie headers.
func TestBridge(t *testing.T) {
	app := fiber.New()
	app.All("/echo/:id?", func(c fiber.Ctx) error {
		return c.SendString(fmt.Sprint(c.Method(), c.OriginalURL(), c.Path(), c.Host(), c.Hostname(), c.Scheme(), c.Cookies("a"), c.Cookies("b"),
			c.Params("id"), c.Query("q"), c.FormValue("f"), c.Get("Origin"), c.Get("Referer"), c.Get("Sec-Fetch-Site"), c.Get("X-Forwarded-For"), string(c.Body())))
	})
	app.All("/cookies", func(c fiber.Ctx) error {
		c.Cookie(&fiber.Cookie{Name: "x", Value: "1", Path: "/", Secure: true, HTTPOnly: true, SameSite: "Strict"})
		c.Cookie(&fiber.Cookie{Name: "y", Value: "2", MaxAge: 5})
		return c.JSON("two")
	})
	app.All("/local", func(c fiber.Ctx) error { return c.Redirect().To("/echo/1?q=2") })
	app.All("/other", func(c fiber.Ctx) error { return c.Redirect().To("https://example.org/x") })
	app.All("/back", func(c fiber.Ctx) error { return c.Redirect().Back("/echo") })
	app.All("/error", func(fiber.Ctx) error { return fiber.ErrForbidden })
	app.All("/nothing", func(c fiber.Ctx) error { return c.SendStatus(http.StatusNoContent) })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()
	t.Cleanup(func() { _ = app.Shutdown() })
	address := "http://" + ln.Addr().String()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	bridge := adaptor.FiberApp(app)

	headers := []http.Header{
		{},
		{"Cookie": {"a=1; b=2"}, "Origin": {"https://evil.example"}, "Sec-Fetch-Site": {"cross-site"}},
		{"Cookie": {"a=1", "b=2"}, "Origin": {"null"}, "Referer": {"http://app.example/x"}, "X-Forwarded-For": {"192.0.2.1", "192.0.2.2"}},
	}
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"} {
		for _, path := range []string{"/echo", "/ECHO/a%2Fb?q=1&q=2", "/echo/%41/", "/cookies", "/local", "/other", "/back", "/error", "/nothing", "/missing"} {
			for _, host := range []string{ln.Addr().String(), "app.example", "app.example:8443"} {
				for i, header := range headers {
					request := func() *http.Request {
						var body io.Reader
						if method != "GET" && method != "HEAD" {
							body = strings.NewReader("f=v+1")
						}
						r, err := http.NewRequest(method, address+path, body)
						if err != nil {
							t.Fatal(err)
						}
						r.Header, r.Host = header.Clone(), host
						if body != nil {
							r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						}
						return r
					}
					real, err := client.Do(request())
					if err != nil {
						t.Fatal(err)
					}
					rec := httptest.NewRecorder()
					bridge(rec, request())
					if a, b := shown(t, method, real), shown(t, method, rec.Result()); a != b {
						t.Errorf("%s %s for %s, headers %d:\nserver %s\nbridge %s", method, path, host, i, a, b)
					}
				}
			}
		}
	}
}

// shown leaves out what only one of them sets: the date, the length, and the type of an
// answer without content. A server drops the content for HEAD.
func shown(t *testing.T, method string, r *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if method == http.MethodHead {
		body = nil
	}
	r.Header.Del("Date")
	r.Header.Del("Content-Length")
	if len(body) == 0 {
		r.Header.Del("Content-Type")
	}
	var lines []string
	for name, values := range r.Header {
		lines = append(lines, name+"="+strings.Join(values, "|"))
	}
	slices.Sort(lines)
	return fmt.Sprint(r.StatusCode, lines, string(body))
}
