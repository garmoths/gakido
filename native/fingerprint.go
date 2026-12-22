package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/bogdanfinn/fhttp/http2"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
)

// buildProfile returns the preset named by spec.Profile, with the ClientHello
// replaced when spec.JA3 is set and the HTTP/2 fingerprint when spec.Akamai is.
func buildProfile(spec *RequestSpec) (profiles.ClientProfile, error) {
	base := resolveProfile(spec.Profile)
	if spec.JA3 == "" && spec.Akamai == "" {
		return base, nil
	}

	helloID := base.GetClientHelloId()
	if spec.JA3 != "" {
		id, err := helloFromJA3(spec.JA3, base)
		if err != nil {
			return base, fmt.Errorf("invalid ja3: %w", err)
		}
		helloID = id
	}

	h2 := h2Fingerprint{
		settings:      base.GetSettings(),
		settingsOrder: base.GetSettingsOrder(),
		windowUpdate:  base.GetConnectionFlow(),
		priorities:    base.GetPriorities(),
		pseudoOrder:   base.GetPseudoHeaderOrder(),
	}
	if spec.Akamai != "" {
		parsed, err := parseAkamai(spec.Akamai)
		if err != nil {
			return base, fmt.Errorf("invalid akamai fingerprint: %w", err)
		}
		h2 = parsed
	}

	return profiles.NewClientProfile(
		helloID, h2.settings, h2.settingsOrder, h2.pseudoOrder, h2.windowUpdate,
		h2.priorities, base.GetHeaderPriority(), base.GetStreamID(), base.GetAllowHTTP(),
		base.GetHttp3Settings(), base.GetHttp3SettingsOrder(), base.GetHttp3PriorityParam(),
		base.GetHttp3PseudoHeaderOrder(), base.GetHttp3SendGreaseFrames(),
	), nil
}

// Names tls-client's JA3 parser uses for values we read from a preset.
var (
	versionNames = map[uint16]string{
		tls.VersionTLS13: "1.3", tls.VersionTLS12: "1.2",
		tls.VersionTLS11: "1.1", tls.VersionTLS10: "1.0",
	}
	curveNames = map[tls.CurveID]string{
		tls.CurveP256: "P256", tls.CurveP384: "P384", tls.CurveP521: "P521",
		tls.X25519: "X25519", tls.X25519MLKEM768: "X25519MLKEM768",
		tls.X25519Kyber768Draft00: "X25519Kyber768",
	}
	certCompressionNames = map[tls.CertCompressionAlgo]string{
		tls.CertCompressionZlib: "zlib", tls.CertCompressionBrotli: "brotli",
		tls.CertCompressionZstd: "zstd",
	}
)

// helloFromJA3 builds a ClientHello from a JA3 string. JA3 only covers the
// version, ciphers, extension IDs, curves and point formats, so the contents of
// the other extensions (signature algorithms, key shares, ...) come from base.
func helloFromJA3(ja3 string, base profiles.ClientProfile) (tls.ClientHelloID, error) {
	parts := strings.Split(ja3, ",")
	if len(parts) != 5 {
		return tls.ClientHelloID{}, fmt.Errorf("want 5 comma-separated fields, got %d", len(parts))
	}
	baseSpec, err := base.GetClientHelloSpec()
	if err != nil {
		return tls.ClientHelloID{}, err
	}

	var sigAlgs, keyShares, compression []string
	versions := []string{"1.3", "1.2"}
	curves := strings.Split(parts[3], "-")
	for _, ext := range baseSpec.Extensions {
		switch e := ext.(type) {
		case *tls.SignatureAlgorithmsExtension:
			for _, alg := range e.SupportedSignatureAlgorithms {
				sigAlgs = append(sigAlgs, fmt.Sprintf("%04x", uint16(alg)))
			}
		case *tls.SupportedVersionsExtension:
			versions = versions[:0]
			for _, v := range e.Versions {
				if name, ok := versionNames[v]; ok {
					versions = append(versions, name)
				}
			}
		case *tls.KeyShareExtension:
			for _, share := range e.KeyShares {
				name, ok := curveNames[share.Group]
				if ok && slices.Contains(curves, strconv.Itoa(int(share.Group))) {
					keyShares = append(keyShares, name)
				}
			}
		case *tls.UtlsCompressCertExtension:
			for _, alg := range e.Algorithms {
				if name, ok := certCompressionNames[alg]; ok {
					compression = append(compression, name)
				}
			}
		}
	}
	// A key share must be for an advertised curve: fall back to the first one.
	for _, curve := range curves {
		if len(keyShares) > 0 {
			break
		}
		if id, err := strconv.ParseUint(curve, 10, 16); err == nil {
			if name, ok := curveNames[tls.CurveID(id)]; ok {
				keyShares = append(keyShares, name)
			}
		}
	}
	if len(compression) == 0 {
		compression = []string{"brotli"}
	}

	factory, err := tls_client.GetSpecFactoryFromJa3String(
		ja3, sigAlgs, sigAlgs, versions, keyShares,
		[]string{"h2", "http/1.1"}, []string{"h2"},
		[]tls_client.CandidateCipherSuites{{KdfId: "HKDF_SHA256", AeadId: "AEAD_AES_128_GCM"}},
		[]uint16{128, 160, 192, 224}, compression, 0x4001, "",
	)
	if err != nil {
		return tls.ClientHelloID{}, err
	}
	// The factory only reports bad ciphers, extensions or curves when it runs.
	if _, err := factory(); err != nil {
		return tls.ClientHelloID{}, err
	}
	return tls.ClientHelloID{Client: "GakidoCustom", Version: "1", SpecFactory: factory}, nil
}

type h2Fingerprint struct {
	settings      map[http2.SettingID]uint32
	settingsOrder []http2.SettingID
	windowUpdate  uint32
	priorities    []http2.Priority
	pseudoOrder   []string
}

var pseudoHeaders = map[string]string{
	"m": ":method", "a": ":authority", "s": ":scheme", "p": ":path",
}

// parseAkamai parses an Akamai HTTP/2 fingerprint:
// SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-header order, for example
// "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p". Settings may be separated
// by ";" or ",".
func parseAkamai(value string) (h2Fingerprint, error) {
	fp := h2Fingerprint{settings: map[http2.SettingID]uint32{}}
	parts := strings.Split(value, "|")
	if len(parts) != 4 {
		return fp, fmt.Errorf("want 4 fields separated by |, got %d", len(parts))
	}

	for _, setting := range strings.FieldsFunc(parts[0], func(r rune) bool { return r == ';' || r == ',' }) {
		numbers, err := parseNumbers(setting, 2)
		if err != nil {
			return fp, fmt.Errorf("setting %q: %w", setting, err)
		}
		if numbers[0] > 0xffff {
			return fp, fmt.Errorf("setting %q: ID out of range", setting)
		}
		id := http2.SettingID(numbers[0])
		fp.settings[id] = numbers[1]
		fp.settingsOrder = append(fp.settingsOrder, id)
	}

	window, err := parseNumbers(parts[1], 1)
	if err != nil {
		return fp, fmt.Errorf("window update %q: %w", parts[1], err)
	}
	fp.windowUpdate = window[0]

	if parts[2] != "0" && parts[2] != "" {
		for _, priority := range strings.Split(parts[2], ",") {
			// stream:exclusive:depends_on:weight, with the weight as 1-256.
			n, err := parseNumbers(priority, 4)
			if err != nil {
				return fp, fmt.Errorf("priority %q: %w", priority, err)
			}
			if n[3] < 1 || n[3] > 256 {
				return fp, fmt.Errorf("priority %q: weight must be 1-256", priority)
			}
			fp.priorities = append(fp.priorities, http2.Priority{
				StreamID: n[0],
				PriorityParam: http2.PriorityParam{
					Exclusive: n[1] == 1, StreamDep: n[2], Weight: uint8(n[3] - 1),
				},
			})
		}
	}

	for _, short := range strings.Split(parts[3], ",") {
		name, ok := pseudoHeaders[short]
		if !ok || slices.Contains(fp.pseudoOrder, name) {
			return fp, fmt.Errorf("pseudo-header order %q: want m, a, s and p once each", parts[3])
		}
		fp.pseudoOrder = append(fp.pseudoOrder, name)
	}
	if len(fp.pseudoOrder) != len(pseudoHeaders) {
		return fp, fmt.Errorf("pseudo-header order %q: want m, a, s and p once each", parts[3])
	}
	return fp, nil
}

// parseNumbers parses exactly count colon-separated unsigned numbers.
func parseNumbers(value string, count int) ([]uint32, error) {
	fields := strings.Split(value, ":")
	if len(fields) != count {
		return nil, fmt.Errorf("want %d numbers, got %d", count, len(fields))
	}
	numbers := make([]uint32, count)
	for i, field := range fields {
		n, err := strconv.ParseUint(field, 10, 32)
		if err != nil {
			return nil, err
		}
		numbers[i] = uint32(n)
	}
	return numbers, nil
}
