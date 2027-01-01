package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNoticesAreOnEveryPage(t *testing.T) {
	page := func() string {
		rec := httptest.NewRecorder()
		render(rec, http.StatusOK, "signin_continue", basePage{})
		return rec.Body.String()
	}
	defer pageNotices.Store(pageNotices.Load())
	list := func() []string { return []string{"plain <HTTP> is on"} }
	pageNotices.Store(&list)
	if got := page(); !strings.Contains(got, "plain &lt;HTTP&gt; is on") {
		t.Errorf("no notice in %q", got)
	}
	list = nil
	if got := page(); strings.Contains(got, "flash-error") {
		t.Errorf("an empty notice in %q", got)
	}
}
