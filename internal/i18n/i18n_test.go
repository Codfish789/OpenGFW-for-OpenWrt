// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package i18n

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestLocaleNormalizationAndCatalogs(t *testing.T) {
	cases := map[string]Locale{
		"zh_CN.UTF-8": LocaleZhHans,
		"zh-Hans":     LocaleZhHans,
		"zh_TW.UTF-8": LocaleZhHant,
		"zh-HK":       LocaleZhHant,
		"ja_JP.UTF-8": LocaleJA,
		"en_US.UTF-8": LocaleEN,
		"":            LocaleEN,
	}
	for raw, want := range cases {
		if got := Normalize(raw); got != want {
			t.Fatalf("Normalize(%q) = %q, want %q", raw, got, want)
		}
	}
	for _, loc := range []Locale{LocaleEN, LocaleZhHans, LocaleZhHant, LocaleJA} {
		for key := range catalogs[LocaleEN] {
			if msg := T(loc, key); msg == "" || msg == key {
				t.Fatalf("missing CLI translation for locale=%s key=%s", loc, key)
			}
		}
	}
}

// TestLuCII18nCompleteCoverage guarantees 100.0% translation coverage across every
// LuCI JS view and menu title for zh_Hans, zh_Hant, and ja locales.
func TestLuCII18nCompleteCoverage(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	luciRoot := filepath.Join(repoRoot, "openwrt", "luci-app-opengfw")
	menuPath := filepath.Join(luciRoot, "root", "usr", "share", "luci", "menu.d", "luci-app-opengfw.json")
	viewDir := filepath.Join(luciRoot, "htdocs", "luci-static", "resources", "view", "opengfw")

	required := make(map[string]struct{})
	rawMenu, err := os.ReadFile(menuPath)
	if err != nil {
		t.Fatalf("read menu.d: %v", err)
	}
	var menuMap map[string]struct {
		Title string `json:"title"`
	}
	if err := json.Unmarshal(rawMenu, &menuMap); err != nil {
		t.Fatalf("parse menu.d: %v", err)
	}
	for _, item := range menuMap {
		if item.Title != "" {
			required[item.Title] = struct{}{}
		}
	}

	re := regexp.MustCompile(`(?:^|[^a-zA-Z0-9_])_\(\s*'((?:\\.|[^'])*)'\s*\)`)
	jsFiles, err := filepath.Glob(filepath.Join(viewDir, "*.js"))
	if err != nil || len(jsFiles) == 0 {
		t.Fatalf("glob LuCI JS views: %v (count=%d)", err, len(jsFiles))
	}
	for _, jf := range jsFiles {
		src, err := os.ReadFile(jf)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllSubmatch(src, -1) {
			k := strings.ReplaceAll(string(m[1]), `\'`, `'`)
			required[k] = struct{}{}
		}
	}
	if len(required) < 100 {
		t.Fatalf("expected >=100 extracted LuCI i18n keys, got %d", len(required))
	}

	for _, locale := range []string{"zh_Hans", "zh_Hant", "ja"} {
		poPath := filepath.Join(luciRoot, "po", locale, "opengfw.po")
		poMap := parsePOMap(t, poPath)
		var missing []string
		for k := range required {
			if strings.TrimSpace(poMap[k]) == "" {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			t.Fatalf("locale %s is missing %d/%d LuCI translations (first 10): %v",
				locale, len(missing), len(required), missing[:min(10, len(missing))])
		}
	}
}

func parsePOMap(t *testing.T, path string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	out := make(map[string]string)
	var curID, curStr string
	hasID, hasStr := false, false
	mode := ""
	flush := func() {
		if hasID && hasStr && curID != "" {
			out[curID] = curStr
		}
		curID, curStr = "", ""
		hasID, hasStr = false, false
		mode = ""
	}
	unquote := func(line string) string {
		a := strings.IndexByte(line, '"')
		b := strings.LastIndexByte(line, '"')
		if a < 0 || b <= a {
			return ""
		}
		s := line[a+1 : b]
		s = strings.ReplaceAll(s, `\"`, `"`)
		s = strings.ReplaceAll(s, `\n`, "\n")
		s = strings.ReplaceAll(s, `\\`, `\`)
		return s
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "msgid "):
			flush()
			curID = unquote(line[6:])
			hasID = true
			mode = "id"
		case strings.HasPrefix(line, "msgstr "):
			curStr = unquote(line[7:])
			hasStr = true
			mode = "str"
		case strings.HasPrefix(line, `"`):
			if mode == "id" {
				curID += unquote(line)
			} else if mode == "str" {
				curStr += unquote(line)
			}
		}
	}
	flush()
	return out
}
