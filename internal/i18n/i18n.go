// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package i18n

import (
	"fmt"
	"os"
	"strings"
)

// Locale identifies a supported CLI display language.
type Locale string

const (
	LocaleEN     Locale = "en"
	LocaleZhHans Locale = "zh-cn"
	LocaleZhHant Locale = "zh-tw"
	LocaleJA     Locale = "ja"
)

// Normalize maps environment/flag values such as "zh_CN.UTF-8", "zh_Hans",
// "zh_TW", or "ja_JP.UTF-8" to a canonical Locale.
func Normalize(raw string) Locale {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexAny(s, ".@"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ReplaceAll(s, "_", "-")
	switch {
	case strings.HasPrefix(s, "zh-tw"), strings.HasPrefix(s, "zh-hk"), strings.HasPrefix(s, "zh-hant"):
		return LocaleZhHant
	case strings.HasPrefix(s, "zh"):
		return LocaleZhHans
	case strings.HasPrefix(s, "ja"):
		return LocaleJA
	default:
		return LocaleEN
	}
}

// Detect inspects OPENGFW_LANG, LC_ALL, LC_MESSAGES, and LANG to pick the CLI locale.
func Detect() Locale {
	for _, env := range []string{"OPENGFW_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return Normalize(v)
		}
	}
	return LocaleEN
}

var catalogs = map[Locale]map[string]string{
	LocaleEN: {
		"cli.title":    "OpenGFW-for-OpenWrt (opengfwd %s) — Enterprise Router DPI & Multi-WAN Policy Firewall",
		"cli.usage":    "Usage:",
		"cli.lang_tip": "Set OPENGFW_LANG=en|zh-cn|zh-tw|ja to switch CLI language.",
		"cli.unknown":  "unknown subcommand %q",
		"cli.val_ok":   "OK: mode=%s wan_targets=%d whitelist=%d blacklist=%d active_analyzers=%v",
	},
	LocaleZhHans: {
		"cli.title":    "OpenGFW-for-OpenWrt (opengfwd %s) — 企业级路由器 DPI 深度包检测与多 WAN 策略防火墙",
		"cli.usage":    "用法：",
		"cli.lang_tip": "可通过设置 OPENGFW_LANG=en|zh-cn|zh-tw|ja 切换命令行语言。",
		"cli.unknown":  "未知子命令 %q",
		"cli.val_ok":   "校验通过：模式=%s 备用WAN=%d 白名单=%d 黑名单=%d 已启用分析器=%v",
	},
	LocaleZhHant: {
		"cli.title":    "OpenGFW-for-OpenWrt (opengfwd %s) — 企業級路由器 DPI 深度封包檢測與多 WAN 策略防火牆",
		"cli.usage":    "用法：",
		"cli.lang_tip": "可透過設定 OPENGFW_LANG=en|zh-cn|zh-tw|ja 切換命令列語言。",
		"cli.unknown":  "未知子命令 %q",
		"cli.val_ok":   "驗證通過：模式=%s 備用WAN=%d 白名單=%d 黑名單=%d 已啟用分析器=%v",
	},
	LocaleJA: {
		"cli.title":    "OpenGFW-for-OpenWrt (opengfwd %s) — エンタープライズルーター DPI・マルチ WAN ポリシーファイアウォール",
		"cli.usage":    "使用方法:",
		"cli.lang_tip": "OPENGFW_LANG=en|zh-cn|zh-tw|ja で CLI の表示言語を切り替えられます。",
		"cli.unknown":  "不明なサブコマンド %q",
		"cli.val_ok":   "検証成功: モード=%s WANターゲット=%d ホワイトリスト=%d ブラックリスト=%d 有効アナライザー=%v",
	},
}

// T formats a localized message for the given locale with English fallback.
func T(loc Locale, key string, args ...any) string {
	tbl := catalogs[loc]
	tmpl, ok := tbl[key]
	if !ok {
		tmpl = catalogs[LocaleEN][key]
	}
	if tmpl == "" {
		tmpl = key
	}
	if len(args) == 0 {
		return tmpl
	}
	return fmt.Sprintf(tmpl, args...)
}
