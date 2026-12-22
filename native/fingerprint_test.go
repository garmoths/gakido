package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
)

const testJA3 = "771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,29-23-24,0"

func TestParseAkamai(t *testing.T) {
	fp, err := parseAkamai("1:65536;4:131072;5:16384|12517377|3:0:0:201,5:1:3:101|m,p,a,s")
	if err != nil {
		t.Fatal(err)
	}
	want := h2Fingerprint{
		settings:      map[http2.SettingID]uint32{1: 65536, 4: 131072, 5: 16384},
		settingsOrder: []http2.SettingID{1, 4, 5},
		windowUpdate:  12517377,
		priorities: []http2.Priority{
			{StreamID: 3, PriorityParam: http2.PriorityParam{Weight: 200}},
			{StreamID: 5, PriorityParam: http2.PriorityParam{Exclusive: true, StreamDep: 3, Weight: 100}},
		},
		pseudoOrder: []string{":method", ":path", ":authority", ":scheme"},
	}
	if !reflect.DeepEqual(fp, want) {
		t.Fatalf("got  %+v\nwant %+v", fp, want)
	}
}

func TestParseAkamaiRejectsMalformed(t *testing.T) {
	for _, value := range []string{
		"", "1:65536|0|0", "x:1|0|0|m,a,s,p", "1|0|0|m,a,s,p", "99999:1|0|0|m,a,s,p",
		"1:1|x|0|m,a,s,p", "1:1|0|3:0:0|m,a,s,p", "1:1|0|3:0:0:0|m,a,s,p",
		"1:1|0|0|m,a,s", "1:1|0|0|m,a,s,x", "1:1|0|0|m,m,s,p",
	} {
		if _, err := parseAkamai(value); err == nil {
			t.Errorf("%q was accepted", value)
		}
	}
}

func TestHelloFromJA3(t *testing.T) {
	id, err := helloFromJA3(testJA3, profiles.Chrome_133)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := id.ToSpec()
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{4865, 4866, 4867, 49195, 49199}; !reflect.DeepEqual(spec.CipherSuites, want) {
		t.Errorf("ciphers %v, want %v", spec.CipherSuites, want)
	}
	if len(spec.Extensions) != 14 {
		t.Errorf("got %d extensions, want 14", len(spec.Extensions))
	}
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *tls.KeyShareExtension:
			// chrome_133 also shares X25519MLKEM768, which this JA3 does not list.
			if len(e.KeyShares) != 1 || e.KeyShares[0].Group != tls.X25519 {
				t.Errorf("unexpected key shares %+v", e.KeyShares)
			}
		case *tls.SignatureAlgorithmsExtension:
			if len(e.SupportedSignatureAlgorithms) != 8 {
				t.Errorf("signature algorithms were not taken from the preset: %v", e.SupportedSignatureAlgorithms)
			}
		}
	}
}

func TestInvalidFingerprintIsReported(t *testing.T) {
	for name, spec := range map[string]RequestSpec{
		"ja3 fields":         {JA3: "771,4865"},
		"ja3 cipher":         {JA3: "771,abc,0-10,29,0"},
		"ja3 extension":      {JA3: "771,4865,0-60000,29,0"},
		"akamai fingerprint": {Akamai: "nonsense"},
	} {
		spec.URL = "https://127.0.0.1:1"
		got := do(t, spec)
		if !strings.HasPrefix(got.Error, "create client: invalid ") {
			t.Errorf("%s: got error %q", name, got.Error)
		}
	}
}
