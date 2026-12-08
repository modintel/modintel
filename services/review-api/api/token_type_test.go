package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func TestOnlyAccessTokensAreAccepted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := "test-secret-123456789012345678901234"
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	r := gin.New()
	r.GET("/api", AuthMiddleware(secret), ok)
	r.GET("/stream", SSEAuth(secret), ok)

	tokens := []struct {
		name  string
		extra jwt.MapClaims
		want  int
	}{
		{"access", jwt.MapClaims{}, http.StatusOK},
		{"unfinished 2fa", jwt.MapClaims{"type": "intermediate", "purpose": "2fa_login"}, http.StatusUnauthorized},
		{"refresh", jwt.MapClaims{"type": "refresh"}, http.StatusUnauthorized},
		{"purpose only", jwt.MapClaims{"purpose": "2fa_login"}, http.StatusUnauthorized},
	}
	send := map[string]func(*http.Request, string){
		"header": func(q *http.Request, raw string) { q.Header.Set("Authorization", "Bearer "+raw) },
		"cookie": func(q *http.Request, raw string) { q.AddCookie(&http.Cookie{Name: "access_token", Value: raw}) },
		"query":  func(q *http.Request, raw string) { q.URL.RawQuery = "token=" + raw },
	}
	routes := map[string][]string{"/api": {"header", "cookie", "query"}, "/stream": {"cookie", "query"}}

	for _, tc := range tokens {
		claims := jwt.MapClaims{"user_id": "u1", "email": "a@example.test", "role": "admin", "exp": time.Now().Add(5 * time.Minute).Unix()}
		for k, v := range tc.extra {
			claims[k] = v
		}
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		for path, places := range routes {
			for _, place := range places {
				t.Run(tc.name+" "+path+" "+place, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodGet, path, nil)
					send[place](req, raw)
					w := httptest.NewRecorder()
					r.ServeHTTP(w, req)
					if w.Code != tc.want {
						t.Fatalf("expected %d, got %d", tc.want, w.Code)
					}
				})
			}
		}
	}
}
