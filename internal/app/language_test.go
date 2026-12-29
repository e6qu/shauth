// SPDX-License-Identifier: AGPL-3.0-or-later
package app

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestLanguageSelection(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct{ accept, preference, region, want string }{
		{"ru-RU, en;q=0.8", "", "", "ru"}, {"en-GB,ru;q=0.1", "", "RU", "en"}, {"de-DE, ru;q=0.8,en;q=0.7", "", "", "ru"},
		{"fr-RU", "", "", "ru"}, {"fr", "", "RU", "ru"}, {"ru", "en", "RU", "en"}, {"en", "ru", "", "ru"}, {"en", "invalid", "", "en"}, {"", "", "", "en"},
	} {
		r := httptest.NewRequest("GET", "https://auth.example.test/login", nil)
		if tc.preference != "" {
			r.AddCookie(&http.Cookie{Name: s.cookieName(preferenceCookie), Value: tc.preference})
		}
		if tc.region != "" {
			r.AddCookie(&http.Cookie{Name: "shauth_region", Value: tc.region})
		}
		r.Header.Set("Accept-Language", tc.accept)
		if got, _, _ := s.locale(r); got != tc.want {
			t.Errorf("%v got %s", tc, got)
		}
	}
}
func TestRussianPages(t *testing.T) {
	for _, pair := range regexp.MustCompile(`\{\{tr "([^"]+)"\}\}`).FindAllStringSubmatch(pageTemplates, -1) {
		if russian[pair[1]] == "" {
			t.Errorf("missing Russian label %q", pair[1])
		}
	}
	for _, code := range []string{"en", "ru"} {
		pages, err := template.New("pages").Funcs(localizedHelpers(code)).Parse(pageTemplates)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"home", "login", "access", "admin", "error", "signed-out", "apps", "logout", "consent", "sessions-all", "device-authorization", "account"} {
			var out strings.Builder
			data := map[string]any{"Account": map[string]string{"IdentitySource": "github", "GitHubLogin": "person"}, "Title": "Sign in", "Error": "Invalid username or password.", "Preference": code, "Status": 403, "Message": "Page not found", "CSRF": "csrf", "Next": "/access", "User": map[string]string{"Username": "<user>"}}
			if err := pages.ExecuteTemplate(&out, name, data); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !strings.Contains(out.String(), `lang="`+code+`"`) || !strings.Contains(out.String(), `action="/language"`) {
				t.Fatalf("%s: missing language control", name)
			}
			if code == "ru" && name == "login" {
				for _, v := range []string{"Запросить доступ через GitHub", "Неверное имя пользователя или пароль.", "Войти через GitHub"} {
					if !strings.Contains(out.String(), v) {
						t.Error("missing", v)
					}
				}
			}
		}
	}
}
func TestLanguageChangeStaysOnOrigin(t *testing.T) {
	s := &Server{}
	for _, target := range []string{"/access", "https://other.example.test/", "//other.example.test"} {
		r := httptest.NewRequest("POST", "https://auth.example.test/language", nil)
		r.PostForm = url.Values{"return_to": {target}, "language": {"ru"}}
		w := httptest.NewRecorder()
		s.changeLanguage(w, r)
		loc := w.Header().Get("Location")
		if w.Code != 303 || loc != "/" && loc != "/access" {
			t.Fatal(w.Code, loc)
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].Value != "ru" {
			t.Fatal("missing protected preference")
		}
	}
}

func TestLanguageReturnKeepsOnlyTheLocalSignInDestination(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://auth.example.test/login?next=%2Faccess&done=Verified&error=Call+support+at+555-0100", nil)
	if got := languageReturn(r); got != "/login?next=%2Faccess" {
		t.Fatalf("language form reflected unexpected fields: %s", got)
	}
}
