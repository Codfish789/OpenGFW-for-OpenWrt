// SPDX-License-Identifier: GPL-3.0-or-later

// po2lmo compiles GNU gettext .po files into OpenWrt LuCI binary .lmo catalogs
// using Paul Hsieh's SuperFastHash (exact compatibility with LuCI template_lmo.c).
// Zero external dependencies so release/package builds always bundle all locales.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type poEntry struct {
	id  string
	str string
}

type lmoIndex struct {
	keyID  uint32
	valID  uint32
	offset uint32
	length uint32
}

// sfhHash implements Paul Hsieh's SuperFastHash matching OpenWrt LuCI template_lmo.c.
func sfhHash(data []byte) uint32 {
	n := len(data)
	if n == 0 {
		return 0
	}
	hash := uint32(n)
	rem := n & 3
	n >>= 2
	i := 0
	for ; n > 0; n-- {
		hash += uint32(data[i]) | (uint32(data[i+1]) << 8)
		hi := uint32(data[i+2]) | (uint32(data[i+3]) << 8)
		tmp := (hi << 11) ^ hash
		hash = (hash << 16) ^ tmp
		i += 4
		hash += hash >> 11
	}
	switch rem {
	case 3:
		hash += uint32(data[i]) | (uint32(data[i+1]) << 8)
		hash ^= hash << 16
		hash ^= uint32(data[i+2]) << 18
		hash += hash >> 11
	case 2:
		hash += uint32(data[i]) | (uint32(data[i+1]) << 8)
		hash ^= hash << 11
		hash += hash >> 17
	case 1:
		hash += uint32(data[i])
		hash ^= hash << 10
		hash += hash >> 1
	}
	hash ^= hash << 3
	hash += hash >> 5
	hash ^= hash << 4
	hash += hash >> 17
	hash ^= hash << 25
	hash += hash >> 6
	return hash
}

func unescapePO(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func extractQuoted(line string) (string, bool) {
	first := strings.IndexByte(line, '"')
	last := strings.LastIndexByte(line, '"')
	if first < 0 || last <= first {
		return "", false
	}
	return unescapePO(line[first+1 : last]), true
}

func parsePO(raw []byte) []poEntry {
	var entries []poEntry
	var curID, curStr string
	hasID, hasStr := false, false
	mode := ""

	flush := func() {
		if hasID && hasStr && curID != "" && curStr != "" {
			entries = append(entries, poEntry{id: curID, str: curStr})
		}
		curID, curStr = "", ""
		hasID, hasStr = false, false
		mode = ""
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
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
			if s, ok := extractQuoted(line[len("msgid "):]); ok {
				curID = s
				hasID = true
				mode = "id"
			}
		case strings.HasPrefix(line, "msgstr "):
			if s, ok := extractQuoted(line[len("msgstr "):]); ok {
				curStr = s
				hasStr = true
				mode = "str"
			}
		case strings.HasPrefix(line, "\""):
			if s, ok := extractQuoted(line); ok {
				if mode == "id" {
					curID += s
				} else if mode == "str" {
					curStr += s
				}
			}
		}
	}
	flush()
	return entries
}

func compileLMO(poPath, lmoPath string) (int, int, error) {
	raw, err := os.ReadFile(poPath)
	if err != nil {
		return 0, 0, err
	}
	entries := parsePO(raw)

	var dataBuf bytes.Buffer
	var idx []lmoIndex

	addRec := func(keyID, valID uint32, val string) {
		b := []byte(val)
		off := uint32(dataBuf.Len())
		dataBuf.Write(b)
		if rem := len(b) % 4; rem != 0 {
			dataBuf.Write(make([]byte, 4-rem))
		}
		idx = append(idx, lmoIndex{
			keyID:  keyID,
			valID:  valID,
			offset: off,
			length: uint32(len(b)),
		})
	}

	addRec(0, 0, "nplurals=1; plural=0;")
	seen := make(map[uint32]struct{}, len(entries))
	count := 0
	for _, e := range entries {
		kid := sfhHash([]byte(e.id))
		if _, dup := seen[kid]; dup {
			continue
		}
		seen[kid] = struct{}{}
		addRec(kid, 1, e.str)
		count++
	}

	sort.Slice(idx, func(i, j int) bool {
		if idx[i].keyID != idx[j].keyID {
			return idx[i].keyID < idx[j].keyID
		}
		return idx[i].valID < idx[j].valID
	})

	indexOffset := uint32(dataBuf.Len())
	out := make([]byte, int(indexOffset)+len(idx)*16+4)
	copy(out, dataBuf.Bytes())
	pos := int(indexOffset)
	for _, e := range idx {
		binary.BigEndian.PutUint32(out[pos:pos+4], e.keyID)
		binary.BigEndian.PutUint32(out[pos+4:pos+8], e.valID)
		binary.BigEndian.PutUint32(out[pos+8:pos+12], e.offset)
		binary.BigEndian.PutUint32(out[pos+12:pos+16], e.length)
		pos += 16
	}
	binary.BigEndian.PutUint32(out[pos:pos+4], indexOffset)

	if err := os.MkdirAll(filepath.Dir(lmoPath), 0o755); err != nil {
		return 0, 0, err
	}
	if err := os.WriteFile(lmoPath, out, 0o644); err != nil {
		return 0, 0, err
	}
	return count, len(out), nil
}

// luciLangCode maps OpenWrt gettext directory names to LuCI i18n .lmo suffixes.
func luciLangCode(dirName string) string {
	switch dirName {
	case "zh_Hans", "zh-cn", "zh_CN":
		return "zh-cn"
	case "zh_Hant", "zh-tw", "zh_TW":
		return "zh-tw"
	default:
		return strings.ToLower(strings.ReplaceAll(dirName, "_", "-"))
	}
}

func main() {
	poDir := flag.String("po-dir", "", "batch compile all <po-dir>/<lang>/<pkg>.po files")
	outDir := flag.String("out-dir", "", "output directory for compiled <pkg>.<luci-lang>.lmo files")
	flag.Parse()

	if *poDir != "" && *outDir != "" {
		langs, err := os.ReadDir(*poDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "po2lmo: %v\n", err)
			os.Exit(1)
		}
		for _, ent := range langs {
			if !ent.IsDir() || ent.Name() == "templates" {
				continue
			}
			langCode := luciLangCode(ent.Name())
			files, err := filepath.Glob(filepath.Join(*poDir, ent.Name(), "*.po"))
			if err != nil {
				continue
			}
			for _, f := range files {
				pkg := strings.TrimSuffix(filepath.Base(f), ".po")
				dst := filepath.Join(*outDir, fmt.Sprintf("%s.%s.lmo", pkg, langCode))
				n, sz, err := compileLMO(f, dst)
				if err != nil {
					fmt.Fprintf(os.Stderr, "po2lmo: %s: %v\n", f, err)
					os.Exit(1)
				}
				fmt.Printf("po2lmo: %s -> %s (%d entries, %d bytes)\n", f, dst, n, sz)
			}
		}
		return
	}

	args := flag.Args()
	if len(args) != 2 {
		fmt.Fprintf(os.Stderr, "Usage:\n  po2lmo <input.po> <output.lmo>\n  po2lmo -po-dir <po_root> -out-dir <lmo_dir>\n")
		os.Exit(2)
	}
	n, sz, err := compileLMO(args[0], args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "po2lmo: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("po2lmo: %s -> %s (%d entries, %d bytes)\n", args[0], args[1], n, sz)
}
