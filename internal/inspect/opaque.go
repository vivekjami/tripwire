package inspect

import (
	"bytes"
	"encoding/base64"
)

// Binary payloads travel through JSON as base64 strings (images, audio, files in requests,
// MCP image/audio content, resource blobs). They are not text: scanning them finds nothing real
// (an encoded value is not recognised by Tier 1 anyway) but does find false positives, and
// "redacting" one corrupts the file. Measured before this rule: 381 of 400 random 1 MiB base64
// blobs contained a spurious CVV. The architecture inspects text parts only (§4.1, WP2.4).
//
// Two narrow rules, decided from the string itself, never from a field name:
//
//  1. a base64 string (bare or a data: URL) whose first bytes are the signature of a known
//     binary format is not inspected at all;
//  2. any other unbroken base64 run of opaqueLen or more characters, wherever it sits (an
//     encrypted blob the client must send back unchanged, a file inside tool arguments), is
//     inspected, but detections that rest only on a nearby keyword are ignored inside it:
//     random characters spell keywords constantly.
const (
	minPayload = 64  // shorter strings are always treated as text
	opaqueLen  = 256 // rule 2
)

var b64Byte = func() (t [256]bool) {
	for _, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=") {
		t[c] = true
	}
	return
}()

func allBase64(p []byte) bool {
	for _, c := range p {
		if !b64Byte[c] {
			return false
		}
	}
	return true
}

// payloadBody returns the base64 part of s: s itself, or what follows ";base64," in a data URL.
func payloadBody(s []byte) []byte {
	if !bytes.HasPrefix(s, []byte("data:")) {
		return s
	}
	head := s[:min(len(s), 200)] // media type and parameters are short
	i := bytes.Index(head, []byte(";base64,"))
	if i < 0 || bytes.ContainsAny(head[:i], " \r\n\t") {
		return nil
	}
	return s[i+len(";base64,"):]
}

var signatures = []struct {
	at    int
	magic string
}{
	{0, "\x89PNG\r\n\x1a\n"}, {0, "\xff\xd8\xff"}, {0, "GIF87a"}, {0, "GIF89a"}, {8, "WEBP"}, {8, "WAVE"},
	{0, "ID3"}, {0, "\xff\xfb"}, {0, "\xff\xf3"}, {0, "\xff\xf2"}, {0, "OggS"}, {0, "fLaC"}, {4, "ftyp"},
	{0, "%PDF-"}, {0, "PK\x03\x04"}, {0, "\x1f\x8b\x08"}, {0, "\x1a\x45\xdf\xa3"},
}

// binaryPayload reports rule 1.
func binaryPayload(s []byte) bool {
	b := payloadBody(s)
	if len(b) < minPayload || !allBase64(b) {
		return false
	}
	var head [18]byte
	enc := base64.RawStdEncoding
	if bytes.IndexByte(b[:24], '-') >= 0 || bytes.IndexByte(b[:24], '_') >= 0 {
		enc = base64.RawURLEncoding
	}
	n, err := enc.Decode(head[:], b[:24])
	if err != nil {
		return false
	}
	for _, sig := range signatures {
		if sig.at+len(sig.magic) <= n && string(head[sig.at:sig.at+len(sig.magic)]) == sig.magic {
			return true
		}
	}
	return false
}

// inOpaqueRun reports rule 2 for the span text[from:to].
func inOpaqueRun(text []byte, from, to int) bool {
	for k := from; k < to; k++ {
		if !b64Byte[text[k]] {
			return false
		}
	}
	for from > 0 && b64Byte[text[from-1]] {
		from--
	}
	for to < len(text) && b64Byte[text[to]] {
		to++
	}
	return to-from >= opaqueLen
}
