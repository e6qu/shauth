// SPDX-License-Identifier: AGPL-3.0-or-later

package app

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/text/language"
)

const preferenceCookie = "shauth_language"

// A saved choice wins. An explicit supported language takes precedence over
// regional hints, even when the browser's first choice is unsupported.
func (s *Server) locale(r *http.Request) (code, preference string, detectRegion bool) {
	if cookie, err := r.Cookie(s.cookieName(preferenceCookie)); err == nil && (cookie.Value == "en" || cookie.Value == "ru") {
		return cookie.Value, cookie.Value, false
	}
	tags, _, err := language.ParseAcceptLanguage(r.Header.Get("Accept-Language"))
	if err == nil {
		region := ""
		for _, tag := range tags {
			base, _, country := tag.Raw()
			switch base.String() {
			case "ru", "en":
				return base.String(), "", false
			}
			if region == "" && country.String() != "ZZ" {
				region = country.String()
			}
		}
		if region == "RU" {
			return "ru", "", false
		}
	}
	if cookie, err := r.Cookie("shauth_region"); err == nil && cookie.Value == "RU" {
		return "ru", "", false
	}
	return "en", "", r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "/login" || r.URL.Path == "/apps" || r.URL.Path == "/access")
}

func (s *Server) changeLanguage(w http.ResponseWriter, r *http.Request) {
	code := r.PostForm.Get("language")
	age := 365 * 24 * 60 * 60
	switch code {
	case "en", "ru":
	case "auto":
		age = -1
	default:
		s.failPage(w, r, http.StatusBadRequest, "Unknown language.")
		return
	}
	s.setCookie(w, &http.Cookie{Name: preferenceCookie, Value: code, Path: "/", HttpOnly: true, MaxAge: age, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, relativeNext(r.PostForm.Get("return_to")), http.StatusSeeOther)
}

func (s *Server) pagesFor(r *http.Request) *template.Template {
	code, _, _ := s.locale(r)
	if code == "ru" {
		return s.russianPages
	}
	return s.templates
}

func localizedHelpers(code string) template.FuncMap {
	h := templateHelpers()
	h["language"] = func() string { return code }
	if code == "ru" {
		h["tr"] = func(key string) (string, error) {
			if value, ok := russian[key]; ok {
				return value, nil
			}
			return "", fmt.Errorf("missing Russian label %q", key)
		}
		h["label"] = func(value any) string {
			original := fmt.Sprint(value)
			if localized, ok := russian[original]; ok {
				return localized
			}
			if localized, ok := notices[original]; ok {
				return localized
			}
			for _, prefix := range []string{"Created the account ", "Registered the application ", "Registered the OAuth client ", "Deleted the OAuth client ", "Invitation sent to "} {
				if strings.HasPrefix(original, prefix) {
					return notices[prefix] + strings.TrimPrefix(original, prefix)
				}
			}
			if strings.HasSuffix(original, " · sessions") {
				return strings.TrimSuffix(original, " · sessions") + " · сеансы"
			}
			return original
		}
		h["moment"] = func(value any) string {
			t, ok := value.(time.Time)
			if !ok || t.IsZero() {
				return "неизвестно"
			}
			return t.UTC().Format("02.01.2006 15:04 MST")
		}
	}
	return h
}

func languageReturn(r *http.Request) string {
	if strings.HasSuffix(r.URL.Path, "/callback") {
		return "/login"
	}
	if r.Method == http.MethodGet {
		// Do not echo arbitrary query values into the language form. In
		// particular, sign-in notices come only from the server.
		q := r.URL.Query()
		keep := url.Values{}
		switch r.URL.Path {
		case "/login":
			if next := q.Get("next"); next != "" {
				keep.Set("next", relativeNext(next))
			}
			if q.Get("reauthenticate") == "1" {
				keep.Set("reauthenticate", "1")
			}
		case "/oauth/consent":
			keep.Set("consent_challenge", q.Get("consent_challenge"))
		case "/oauth/device":
			keep.Set("device_challenge", q.Get("device_challenge"))
			keep.Set("user_code", q.Get("user_code"))
		case "/accept-invitation":
			keep.Set("token", q.Get("token"))
		}
		destination := url.URL{Path: r.URL.Path, RawQuery: keep.Encode()}
		return relativeNext(destination.RequestURI())
	}
	if r.URL.Path == "/login" {
		return "/login"
	}
	return "/"
}
