package microverse

import (
	"net/http/httptest"
	"testing"
)

func BenchmarkHRRegister(b *testing.B) {
	now := hrTestClock(hrGoldenDay)()
	payday := hrCurrentPayday(now)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hrRegister(now, payday)
	}
}

func BenchmarkIISRequestsPage(b *testing.B) {
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/Requests.aspx?q=Leeds", nil)
		s.ServeHTTP(w, req)
	}
}

func BenchmarkIISDetailPage(b *testing.B) {
	s := hrTestServer(hrGoldenDay)
	defer s.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/Request.aspx?id=9584", nil)
		s.ServeHTTP(w, req)
	}
}
