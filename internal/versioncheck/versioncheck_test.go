package versioncheck

import "testing"

func TestCompareReleaseVersions(t *testing.T) {
	tests := []struct {
		local, remote string
		want          bool
	}{
		{"v1.2.3", "v1.2.4", true},
		{"1.2.3", "v1.3.0", true},
		{"1.2.3", "1.2.3", false},
		{"1.2.4", "1.2.3", false},
		{"dev", "v1.2.3", false},
		{"v1.2.3", "dev", false},
		{"v1.2.3-rc.1", "v1.2.3", true},
		{"v1.2.3", "v1.2.4-rc.1", true},
	}
	for _, tt := range tests {
		if got := Newer(tt.local, tt.remote); got != tt.want {
			t.Fatalf("Newer(%q, %q) = %v, want %v", tt.local, tt.remote, got, tt.want)
		}
	}
}

func TestAtLeastComparesReleaseNumbersOnly(t *testing.T) {
	tests := []struct {
		v, min string
		want   bool
	}{
		{"v1.5.42", "1.5.42", true},
		{"1.6.0", "1.5.42", true},
		{"1.5.41", "1.5.42", false},
		{"1.5.9", "1.5.10", false},
		{"v1.5.42-3-gabcdef", "1.5.42", true},
		{"dev", "1.5.42", false},
		{"", "1.5.42", false},
	}
	for _, tt := range tests {
		if got := AtLeast(tt.v, tt.min); got != tt.want {
			t.Fatalf("AtLeast(%q, %q) = %v, want %v", tt.v, tt.min, got, tt.want)
		}
	}
}
