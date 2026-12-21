// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestSFHHashAndCompileLMO(t *testing.T) {
	if sfhHash(nil) != 0 {
		t.Fatalf("empty sfhHash must be 0")
	}
	if sfhHash([]byte("a")) == sfhHash([]byte("b")) {
		t.Fatalf("distinct single-byte hashes collided")
	}
	if got := unescapePO(`hello\n\t\"world\"\\`); got != "hello\n\t\"world\"\\" {
		t.Fatalf("unexpected unescapePO: %q", got)
	}
	if luciLangCode("zh_Hans") != "zh-cn" || luciLangCode("zh_Hant") != "zh-tw" || luciLangCode("ja") != "ja" {
		t.Fatalf("unexpected luciLangCode mapping")
	}

	dir := t.TempDir()
	poPath := filepath.Join(dir, "sample.po")
	lmoPath := filepath.Join(dir, "sample.zh-cn.lmo")
	po := "\xEF\xBB\xBF" + `msgid ""
msgstr ""
"Content-Type: text/plain; charset=UTF-8\n"
"Plural-Forms: nplurals=2; plural=(n != 1);\n"

msgid "Hello"
msgstr "你好"

#, fuzzy
msgid "FuzzySkip"
msgstr "不应该出现"

msgid "Line1\nLine2"
msgstr "第一行\n第二行"
`
	if err := os.WriteFile(poPath, []byte(po), 0o644); err != nil {
		t.Fatal(err)
	}
	count, sz, err := compileLMO(poPath, lmoPath)
	if err != nil {
		t.Fatalf("compileLMO failed: %v", err)
	}
	if count != 2 || sz < 36 {
		t.Fatalf("expected 2 entries (fuzzy skipped) and valid binary size, got count=%d sz=%d", count, sz)
	}
	raw, err := os.ReadFile(lmoPath)
	if err != nil {
		t.Fatal(err)
	}
	idxOff := binary.BigEndian.Uint32(raw[len(raw)-4:])
	// compileLMO always prepends the nplurals header entry (keyID=0, valID=0) alongside the 2 translations.
	if int(idxOff)+(count+1)*16+4 != len(raw) {
		t.Fatalf("corrupt LMO trailer: idxOff=%d totalLen=%d", idxOff, len(raw))
	}
	// Verify Plural-Forms header extraction and valID == sfhHash(msgstr).
	headerVal := string(raw[binary.BigEndian.Uint32(raw[idxOff+8:idxOff+12]) : binary.BigEndian.Uint32(raw[idxOff+8:idxOff+12])+binary.BigEndian.Uint32(raw[idxOff+12:idxOff+16])])
	if headerVal != "nplurals=2; plural=(n != 1);" {
		t.Fatalf("expected parsed Plural-Forms header, got %q", headerVal)
	}
	helloKey := sfhHash([]byte("Hello"))
	helloVal := sfhHash([]byte("你好"))
	foundHello := false
	for p := int(idxOff); p < len(raw)-4; p += 16 {
		k := binary.BigEndian.Uint32(raw[p : p+4])
		v := binary.BigEndian.Uint32(raw[p+4 : p+8])
		if k == helloKey {
			foundHello = true
			if v != helloVal {
				t.Fatalf("valID mismatch for Hello: got 0x%08x want 0x%08x", v, helloVal)
			}
		}
	}
	if !foundHello {
		t.Fatalf("Hello key not found in compiled LMO index")
	}
	// Verify signed-byte tail sign-extension matches OpenWrt LuCI lmo.c sfh_hash:
	// 1-byte high-bit input (0xFF = signed char -1) and 3-byte UTF-8 ("中" = E4 B8 AD, last byte 0xAD = -83).
	refSignedTail := func(b []byte) uint32 {
		h := uint32(len(b))
		switch len(b) {
		case 1:
			h += uint32(int32(int8(b[0])))
			h ^= h << 10
			h += h >> 1
		case 3:
			h += uint32(b[0]) | (uint32(b[1]) << 8)
			h ^= h << 16
			h ^= uint32(int32(int8(b[2]))) << 18
			h += h >> 11
		}
		h ^= h << 3
		h += h >> 5
		h ^= h << 4
		h += h >> 17
		h ^= h << 25
		h += h >> 6
		return h
	}
	if got, want := sfhHash([]byte{0xFF}), refSignedTail([]byte{0xFF}); got != want {
		t.Fatalf("sfhHash(0xFF) mismatch: got 0x%08x want 0x%08x", got, want)
	}
	if got, want := sfhHash([]byte("中")), refSignedTail([]byte("中")); got != want {
		t.Fatalf("sfhHash(UTF-8 3B) mismatch: got 0x%08x want 0x%08x", got, want)
	}
}
