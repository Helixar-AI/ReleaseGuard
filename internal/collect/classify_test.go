package collect

import "testing"

func TestIsText_Table(t *testing.T) {
	tests := []struct {
		mime     string
		wantText bool
	}{
		{mime: "text/plain; charset=utf-8", wantText: true},
		{mime: "application/json", wantText: true},
		{mime: "application/xml", wantText: true},
		{mime: "application/javascript", wantText: true},
		{mime: "application/x-sh", wantText: true},
		{mime: "application/octet-stream", wantText: false},
		{mime: "image/png", wantText: false},
	}

	for _, tt := range tests {
		t.Run(tt.mime, func(t *testing.T) {
			if got := IsText(tt.mime); got != tt.wantText {
				t.Errorf("IsText(%q) = %t, want %t", tt.mime, got, tt.wantText)
			}
		})
	}
}
