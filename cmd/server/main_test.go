package main

import "testing"

func TestNormalizeBasePath(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "/": "", "example": "/example", "/example/": "/example", "/a/b": "/a/b",
	} {
		if got, err := normalizeBasePath(in); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"/a//b", "/..", "/a/./b", "/{id}", "/a b", `/"x`} {
		if got, err := normalizeBasePath(bad); err == nil {
			t.Errorf("%q should be rejected, got %q", bad, got)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	c, err := loadConfig(func(string) string { return "" })
	if err != nil || c.dataDir != "/data" || c.trustProxy {
		t.Fatalf("defaults: %+v, %v", c, err)
	}
	for key, val := range map[string]string{"MAX_SECRETS": "0", "TRUST_PROXY": "maybe", "CREATE_PER_MINUTE": "x"} {
		if _, err := loadConfig(func(k string) string {
			if k == key {
				return val
			}
			return ""
		}); err == nil {
			t.Errorf("%s=%s should be rejected", key, val)
		}
	}
}
