// SPDX-License-Identifier: GPL-3.0-or-later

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
	po := `msgid ""
msgstr "Content-Type: text/plain; charset=UTF-8\n"

msgid "Hello"
msgstr "你好"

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
		t.Fatalf("expected 2 entries and valid binary size, got count=%d sz=%d", count, sz)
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
}
