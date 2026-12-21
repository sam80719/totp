package web

import (
	"crypto/rand"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"totp-login/internal/mfa"
	"totp-login/internal/security"
	"totp-login/internal/store"
)

var (
	reCSRF     = regexp.MustCompile(`name="csrf_token" value="([0-9a-f]+)"`)
	reCaptcha  = regexp.MustCompile(`name="captcha_id" value="([A-Za-z0-9]+)"`)
	reSecret   = regexp.MustCompile(`<code class="secret">([A-Z2-7 ]+)</code>`)
	reRecovery = regexp.MustCompile(`<code>([A-Z2-7]{5}-[A-Z2-7]{5})</code>`)
)

type harness struct {
	t       *testing.T
	srv     *httptest.Server
	client  *http.Client
	repo    *store.Memory
	captcha *store.MemoryCaptcha
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	c, _ := security.NewCipher(key)
	repo, cs := store.NewMemory(), store.NewMemoryCaptcha()
	s, err := New(repo, cs, c, Options{Issuer: "Test", RatePerMin: 1000})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &harness{t: t, srv: ts, client: newClient(), repo: repo, captcha: cs}
}

func newClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func (h *harness) get(c *http.Client, path string) (*http.Response, string) {
	h.t.Helper()
	resp, err := c.Get(h.srv.URL + path)
	if err != nil {
		h.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (h *harness) post(c *http.Client, path string, form url.Values) (*http.Response, string) {
	h.t.Helper()
	resp, err := c.PostForm(h.srv.URL+path, form)
	if err != nil {
		h.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func find(t *testing.T, re *regexp.Regexp, body string) string {
	t.Helper()
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("pattern %s not found in:\n%s", re, body)
	}
	return m[1]
}

func expectRedirect(t *testing.T, resp *http.Response, want string) {
	t.Helper()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != want {
		t.Fatalf("want 303 -> %s, got %d -> %s", want, resp.StatusCode, resp.Header.Get("Location"))
	}
}

// formPage 讀取含 captcha 的表單頁，回傳 csrf、captcha id 與正確答案。
func (h *harness) formPage(c *http.Client, path string) (csrf, capID, answer string) {
	_, body := h.get(c, path)
	csrf, capID = find(h.t, reCSRF, body), find(h.t, reCaptcha, body)
	return csrf, capID, h.captcha.Peek(capID)
}

func (h *harness) register(c *http.Client, user, pw string) {
	csrf, id, ans := h.formPage(c, "/register")
	resp, body := h.post(c, "/register", url.Values{"csrf_token": {csrf}, "captcha_id": {id}, "captcha": {ans},
		"username": {user}, "password": {pw}, "password_confirm": {pw}})
	if resp.StatusCode != http.StatusSeeOther {
		h.t.Fatalf("register failed: %d %s", resp.StatusCode, body)
	}
}

func (h *harness) login(c *http.Client, user, pw string) (*http.Response, string) {
	csrf, id, ans := h.formPage(c, "/login")
	return h.post(c, "/login", url.Values{"csrf_token": {csrf}, "captcha_id": {id}, "captcha": {ans},
		"username": {user}, "password": {pw}})
}

func sessionCookie(c *http.Client, base string) string {
	u, _ := url.Parse(base)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == cookieName {
			return ck.Value
		}
	}
	return ""
}

func TestFullLoginFlow(t *testing.T) {
	h := newHarness(t)
	c := h.client

	// ---- 註冊：captcha 錯誤會被擋 ----
	csrf, id, _ := h.formPage(c, "/register")
	resp, body := h.post(c, "/register", url.Values{"csrf_token": {csrf}, "captcha_id": {id}, "captcha": {"000000x"},
		"username": {"alice"}, "password": {"Passw0rd!"}, "password_confirm": {"Passw0rd!"}})
	if resp.StatusCode != 400 || !strings.Contains(body, "圖形驗證碼錯誤") {
		t.Fatalf("bad captcha on register should fail: %d", resp.StatusCode)
	}
	h.register(c, "alice", "Passw0rd!")

	// ---- 重複帳號 ----
	csrf, id, ans := h.formPage(c, "/register")
	_, body = h.post(c, "/register", url.Values{"csrf_token": {csrf}, "captcha_id": {id}, "captcha": {ans},
		"username": {"alice"}, "password": {"Passw0rd!"}, "password_confirm": {"Passw0rd!"}})
	if !strings.Contains(body, "此帳號已被使用") {
		t.Fatal("duplicate username should be rejected")
	}

	// ---- 登入：captcha 錯誤 ----
	csrf, id, ans = h.formPage(c, "/login")
	wrong := string(rune('0'+(ans[0]-'0'+1)%10)) + ans[1:] // 改掉第一位數字
	_, body = h.post(c, "/login", url.Values{"csrf_token": {csrf}, "captcha_id": {id}, "captcha": {wrong},
		"username": {"alice"}, "password": {"Passw0rd!"}})
	if !strings.Contains(body, "圖形驗證碼錯誤") {
		t.Fatal("wrong captcha should fail even with correct password")
	}
	// captcha 不能重複使用
	_, body = h.post(c, "/login", url.Values{"csrf_token": {csrf}, "captcha_id": {id}, "captcha": {ans},
		"username": {"alice"}, "password": {"Passw0rd!"}})
	if !strings.Contains(body, "圖形驗證碼錯誤") {
		t.Fatal("captcha must be single-use")
	}

	// ---- 登入：密碼錯誤（通用訊息）----
	_, body = h.login(c, "alice", "wrong-password")
	if !strings.Contains(body, "帳號或密碼錯誤") {
		t.Fatal("wrong password should fail with generic message")
	}
	_, body = h.login(c, "nobody", "whatever1")
	if !strings.Contains(body, "帳號或密碼錯誤") {
		t.Fatal("unknown user should get same generic message")
	}

	// ---- 帳密正確 → 進入 MFA 綁定，且 session id 必須更換 ----
	before := sessionCookie(c, h.srv.URL)
	resp, _ = h.login(c, "alice", "Passw0rd!")
	expectRedirect(t, resp, "/mfa/setup")
	if after := sessionCookie(c, h.srv.URL); after == "" || after == before {
		t.Fatal("session must be rotated after password step")
	}
	// 尚未完成 MFA 不能進會員中心
	resp, _ = h.get(c, "/dashboard")
	expectRedirect(t, resp, "/login")

	// ---- 綁定 TOTP ----
	_, body = h.get(c, "/mfa/setup")
	secret := strings.ReplaceAll(find(t, reSecret, body), " ", "")
	if !strings.Contains(body, "data:image/png;base64,") {
		t.Fatal("setup page should embed QR code")
	}
	csrf = find(t, reCSRF, body)
	resp, _ = h.post(c, "/mfa/setup", url.Values{"csrf_token": {csrf}, "code": {"000000"}})
	if resp.StatusCode != 401 {
		t.Fatalf("wrong setup code should fail, got %d", resp.StatusCode)
	}
	code, _ := mfa.CodeAt(secret, time.Now())
	resp, body = h.post(c, "/mfa/setup", url.Values{"csrf_token": {csrf}, "code": {code}})
	if resp.StatusCode != 200 {
		t.Fatalf("setup should succeed: %d %s", resp.StatusCode, body)
	}
	codes := reRecovery.FindAllStringSubmatch(body, -1)
	if len(codes) != recoveryCount {
		t.Fatalf("want %d recovery codes, got %d", recoveryCount, len(codes))
	}
	resp, body = h.get(c, "/dashboard")
	if resp.StatusCode != 200 || !strings.Contains(body, "alice") {
		t.Fatal("dashboard should be reachable after MFA")
	}

	// ---- 登出 ----
	csrf = find(t, reCSRF, body)
	resp, _ = h.post(c, "/logout", url.Values{"csrf_token": {csrf}})
	expectRedirect(t, resp, "/login?m=logged_out")
	resp, _ = h.get(c, "/dashboard")
	expectRedirect(t, resp, "/login")

	// ---- 再次登入 → 走 verify，不能重新綁定 ----
	resp, _ = h.login(c, "alice", "Passw0rd!")
	expectRedirect(t, resp, "/mfa/verify")
	resp, _ = h.get(c, "/mfa/setup")
	expectRedirect(t, resp, "/mfa/verify")

	// 重放綁定時用過的同一組碼 → 拒絕
	_, body = h.get(c, "/mfa/verify")
	csrf = find(t, reCSRF, body)
	resp, _ = h.post(c, "/mfa/verify", url.Values{"csrf_token": {csrf}, "code": {code}})
	if resp.StatusCode != 401 {
		t.Fatalf("replayed TOTP must be rejected, got %d", resp.StatusCode)
	}
	// 下一個時間窗的碼（在容許誤差內）→ 成功
	next, _ := mfa.CodeAt(secret, time.Now().Add(mfa.Period*time.Second))
	resp, _ = h.post(c, "/mfa/verify", url.Values{"csrf_token": {csrf}, "code": {next}})
	expectRedirect(t, resp, "/dashboard")

	// ---- 救援碼登入，且只能用一次 ----
	rc := codes[0][1]
	for i, wantOK := range []bool{true, false} {
		c2 := newClient()
		resp, _ = h.login(c2, "alice", "Passw0rd!")
		expectRedirect(t, resp, "/mfa/verify")
		_, body = h.get(c2, "/mfa/verify")
		resp, _ = h.post(c2, "/mfa/verify", url.Values{"csrf_token": {find(t, reCSRF, body)}, "code": {strings.ToLower(rc)}})
		if ok := resp.StatusCode == http.StatusSeeOther; ok != wantOK {
			t.Fatalf("recovery attempt %d: want ok=%v got status %d", i, wantOK, resp.StatusCode)
		}
	}
}

func TestMFABruteForceKillsSession(t *testing.T) {
	h := newHarness(t)
	c := h.client
	h.register(c, "bob", "Passw0rd!")
	h.login(c, "bob", "Passw0rd!")
	_, body := h.get(c, "/mfa/setup")
	secret := strings.ReplaceAll(find(t, reSecret, body), " ", "")
	code, _ := mfa.CodeAt(secret, time.Now())
	h.post(c, "/mfa/setup", url.Values{"csrf_token": {find(t, reCSRF, body)}, "code": {code}})
	h.post(c, "/logout", url.Values{"csrf_token": {find(t, reCSRF, func() string { _, b := h.get(c, "/dashboard"); return b }())}})

	h.login(c, "bob", "Passw0rd!")
	_, body = h.get(c, "/mfa/verify")
	csrf := find(t, reCSRF, body)
	var resp *http.Response
	for i := 0; i < maxMFAAttempt; i++ {
		resp, _ = h.post(c, "/mfa/verify", url.Values{"csrf_token": {csrf}, "code": {"000000"}})
	}
	expectRedirect(t, resp, "/login?m=mfa_locked")
	// session 已作廢，即使拿到正確的碼也不能繼續
	good, _ := mfa.CodeAt(secret, time.Now().Add(mfa.Period*time.Second))
	resp, _ = h.post(c, "/mfa/verify", url.Values{"csrf_token": {csrf}, "code": {good}})
	expectRedirect(t, resp, "/login?m=expired")
}

func TestAccountLockout(t *testing.T) {
	h := newHarness(t)
	c := h.client
	h.register(c, "carol", "Passw0rd!")
	for i := 0; i < maxLoginFails; i++ {
		h.login(c, "carol", "bad-password")
	}
	_, body := h.login(c, "carol", "Passw0rd!")
	if !strings.Contains(body, "暫時鎖定") {
		t.Fatal("account should be locked after repeated failures")
	}
}

func TestCSRFRequired(t *testing.T) {
	h := newHarness(t)
	c := h.client
	_, id, ans := h.formPage(c, "/login")
	resp, _ := h.post(c, "/login", url.Values{"captcha_id": {id}, "captcha": {ans},
		"username": {"x"}, "password": {"y"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF must be 403, got %d", resp.StatusCode)
	}
}

func TestRateLimit(t *testing.T) {
	l := newIPLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !l.allow("1.2.3.4") {
			t.Fatal("should allow within burst")
		}
	}
	if l.allow("1.2.3.4") {
		t.Fatal("should block after burst")
	}
	if !l.allow("5.6.7.8") {
		t.Fatal("other IP unaffected")
	}
}
