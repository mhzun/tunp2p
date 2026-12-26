package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// asObject 把 JSON 值收敛成 map，unwrap 掉常见的 data 外层包装。
func asObject(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		if inner, ok := m["data"].(map[string]any); ok && len(m) == 1 {
			return inner
		}
		return m
	}
	return nil
}

// findList 在若干候选键里找出数组，支持 {"users":[...]} / {"data":{"users":[...]}} / [...]。
func findList(v any, keys ...string) ([]any, bool) {
	if arr, ok := v.([]any); ok {
		return arr, true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	for _, k := range keys {
		if arr, ok := m[k].([]any); ok {
			return arr, true
		}
	}
	for _, k := range []string{"data", "items", "results", "list"} {
		if sub, ok := m[k]; ok {
			if arr, ok := findList(sub, keys...); ok {
				return arr, true
			}
		}
	}
	return nil, false
}

// str 返回第一个存在且非空的字符串字段，键名大小写都试过。
func str(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		v, ok := lookup(m, k)
		if !ok {
			continue
		}
		if s := stringify(v); s != "" {
			return s
		}
	}
	return ""
}

// num 返回第一个存在的数值字段。
func num(m map[string]any, keys ...string) (float64, bool) {
	if m == nil {
		return 0, false
	}
	for _, k := range keys {
		if v, ok := lookup(m, k); ok {
			switch t := v.(type) {
			case float64:
				return t, true
			case string:
				if f, err := strconv.ParseFloat(t, 64); err == nil {
					return f, true
				}
			}
		}
	}
	return 0, false
}

// lookup 先精确取键，再退化为大小写不敏感匹配，兼容驼峰命名的服务端。
func lookup(m map[string]any, k string) (any, bool) {
	if v, ok := m[k]; ok {
		return v, true
	}
	for mk, v := range m {
		if strings.EqualFold(mk, k) {
			return v, true
		}
	}
	return nil, false
}

// stringify 把标量转成展示文本；嵌套对象按“里面藏着一个 token”处理。
func stringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case map[string]any:
		return str(t, "token", "jwt", "value", "secret", "string")
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			if s := stringify(e); s != "" {
				parts = append(parts, s)
			}
		}
		return joinComma(parts)
	default:
		return fmt.Sprint(t)
	}
}

func joinComma(parts []string) string {
	s := ""
	for i, p := range parts {
		if i > 0 {
			s += ", "
		}
		s += p
	}
	return s
}

// tokenOf 从响应里取出 token 字符串，兼容 {"token":"..."} 与 {"token":{"jwt":"..."}}。
func tokenOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	m := asObject(v)
	if s := str(m, "token", "initial_token", "api_token", "jwt", "access_token", "secret"); s != "" {
		return s
	}
	for _, k := range []string{"user", "data", "result"} {
		if sub, ok := lookup(m, k); ok {
			if s := tokenOf(sub); s != "" {
				return s
			}
		}
	}
	return ""
}

// accessTokenOf 取登录返回的 JWT：优先 data.access_token，再退到其它常见键名。
func accessTokenOf(v any) string {
	m := flatten(asObject(v))
	if s := str(m, "access_token", "accessToken", "jwt", "token", "api_token"); s != "" {
		return s
	}
	return tokenOf(v)
}

func jtiOf(v any) string {
	m := asObject(v)
	if s := str(m, "jti", "id", "token_id", "kid"); s != "" {
		return s
	}
	if sub, ok := lookup(m, "token"); ok {
		return str(asObject(sub), "jti", "id", "token_id", "kid")
	}
	return ""
}

// userRow 从单个用户对象里抽出要展示的列。
type userRow struct {
	username  string
	status    string
	tokenCnt  string
	createdAt string
	id        string
}

func toUserRow(v any) userRow {
	m, ok := v.(map[string]any)
	if !ok {
		// 服务端可能只回了用户名数组。
		return userRow{username: stringify(v)}
	}
	r := userRow{
		username:  str(m, "username", "name", "user", "login"),
		status:    str(m, "status", "state"),
		tokenCnt:  stringify(firstPresent(m, "token_count", "tokens", "active_tokens", "api_tokens")),
		createdAt: fmtTime(firstPresent(m, "created_at", "created", "createdAt", "ctime")),
		id:        str(m, "id", "user_id", "uid"),
	}
	if r.status == "" {
		if en, ok := lookup(m, "enabled"); ok {
			if b, ok := en.(bool); ok {
				if b {
					r.status = "启用"
				} else {
					r.status = "禁用"
				}
			}
		}
	}
	if r.tokenCnt == "" {
		if arr, ok := findList(m, "tokens", "api_tokens"); ok {
			r.tokenCnt = strconv.Itoa(len(arr))
		}
	}
	return r
}

func firstPresent(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := lookup(m, k); ok {
			return v
		}
	}
	return nil
}

// flatten 展平一层嵌套，让 {"connections":{"online":5}} 也能按 online 取到值。
func flatten(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
		sub, ok := v.(map[string]any)
		if !ok {
			continue
		}
		for sk, sv := range sub {
			if _, exists := lookup(out, sk); !exists {
				out[sk] = sv
			}
		}
	}
	return out
}

// countOf 把“数量”类字段统一成文本：数字直接格式化，数组取长度，对象看 count。
func countOf(m map[string]any, keys ...string) (string, bool) {
	for _, k := range keys {
		v, ok := lookup(m, k)
		if !ok {
			continue
		}
		switch t := v.(type) {
		case []any:
			return strconv.Itoa(len(t)), true
		case map[string]any:
			if f, ok := num(t, "count", "total", "online", "active", "num"); ok {
				return strconv.FormatFloat(f, 'f', -1, 64), true
			}
		default:
			if f, ok := num(map[string]any{k: v}, k); ok {
				return strconv.FormatFloat(f, 'f', -1, 64), true
			}
		}
	}
	return "", false
}

// fmtTime 兼容 RFC3339 字符串与秒级时间戳，解析不了就原样返回。
func fmtTime(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case float64:
		return time.Unix(int64(t), 0).In(time.Local).Format("2006-01-02 15:04:05")
	case string:
		if t == "" {
			return ""
		}
		if n, err := strconv.ParseFloat(t, 64); err == nil {
			return time.Unix(int64(n), 0).In(time.Local).Format("2006-01-02 15:04:05")
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
			if ts, err := time.Parse(layout, t); err == nil {
				return ts.In(time.Local).Format("2006-01-02 15:04:05")
			}
		}
		return t
	default:
		return stringify(v)
	}
}

// humanDuration 把秒数写成紧凑形式，最多保留两级单位：2592000 -> 30天，112345 -> 1天7h。
func humanDuration(secs float64) string {
	d := time.Duration(secs * float64(time.Second))
	if d < 0 {
		d = 0
	}
	parts := make([]string, 0, 4)
	if days := int64(d.Hours()) / 24; days > 0 {
		parts = append(parts, strconv.FormatInt(days, 10)+"天")
		d -= time.Duration(days) * 24 * time.Hour
	}
	if h := int(d.Hours()); h > 0 {
		parts = append(parts, strconv.Itoa(h)+"h")
		d -= time.Duration(h) * time.Hour
	}
	if m := int(d.Minutes()); m > 0 {
		parts = append(parts, strconv.Itoa(m)+"m")
		d -= time.Duration(m) * time.Minute
	}
	if s := int(d.Seconds()); s > 0 || len(parts) == 0 {
		parts = append(parts, strconv.Itoa(s)+"s")
	}
	if len(parts) > 2 {
		parts = parts[:2]
	}
	return strings.Join(parts, "")
}

// fields 按“标签：值”输出两列对齐的摘要，先攒行、flush 时按最宽标签对齐。
type fields struct {
	w     io.Writer
	rows  [][2]string
	count int
}

func newFields(w io.Writer) *fields { return &fields{w: w} }

func (f *fields) line(label, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	f.count++
	f.rows = append(f.rows, [2]string{label, value})
}

func (f *fields) flush() {
	width := 0
	for _, r := range f.rows {
		if n := displayWidth(r[0]); n > width {
			width = n
		}
	}
	for _, r := range f.rows {
		fmt.Fprintf(f.w, "  %s  %s\n", pad(r[0], width), r[1])
	}
}

// displayWidth 近似计算终端占位宽度：CJK 与全角字符按 2 计。
func displayWidth(s string) int {
	n := 0
	for _, r := range s {
		switch {
		case r < 0x1100:
			n++
		case r <= 0x115F, r >= 0x2E80 && r <= 0xA4CF && r != 0x303F,
			r >= 0xAC00 && r <= 0xD7A3, r >= 0xF900 && r <= 0xFAFF,
			r >= 0xFE30 && r <= 0xFE4F, r >= 0xFF00 && r <= 0xFF60,
			r >= 0xFFE0 && r <= 0xFFE6:
			n += 2
		default:
			n++
		}
	}
	return n
}

// pad 用空格把 s 补到 width 个终端列。
func pad(s string, width int) string {
	if n := displayWidth(s); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s
}

// dumpScalars 是状态结构不认识时的兜底：把所有标量字段列出来。
func dumpScalars(w io.Writer, m map[string]any) {
	f := newFields(w)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch m[k].(type) {
		case map[string]any, []any:
			continue
		}
		f.line(k, stringify(m[k]))
	}
	f.flush()
}

func writeJSON(w io.Writer, v any) {
	b, err := json.MarshalIndent(v, "  ", "  ")
	if err != nil {
		fmt.Fprintf(w, "  %#v\n", v)
		return
	}
	fmt.Fprintf(w, "  %s\n", b)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
