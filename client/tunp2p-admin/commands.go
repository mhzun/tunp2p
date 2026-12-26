package main

import (
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// login 调 POST /api/v1/admin/login 换 JWT，并写进 ~/.tunp2p-admin-token（0600）。
func login(c *client, username, password string, w io.Writer) error {
	v, err := c.post(apiPrefix+"/login", map[string]any{"username": username, "password": password})
	if err != nil {
		return err
	}
	token := accessTokenOf(v)
	if token == "" {
		return fmt.Errorf("登录成功但响应里没有 access_token 字段，请确认服务端返回结构")
	}
	path, err := saveToken(token)
	if err != nil {
		return err
	}
	fmt.Fprintln(w, "登录成功，token 已保存（有效期 2 小时）")
	fmt.Fprintf(w, "token 文件: %s（权限 0600）\n", path)
	return nil
}

// userCreate 调 POST /api/v1/admin/users，并把返回的初始 token 打出来。
func userCreate(c *client, username, password string, w io.Writer) error {
	v, err := c.post(apiPrefix+"/users", map[string]any{"username": username, "password": password})
	if err != nil {
		return err
	}
	m := flatten(asObject(v))

	fmt.Fprintf(w, "已创建用户 %s\n", username)
	f := newFields(w)
	f.line("用户名", orDefault(str(m, "username", "name", "user", "login"), username))
	f.line("用户 ID", str(m, "id", "user_id", "uid"))
	f.line("状态", str(m, "status", "state"))
	f.line("初始 token", tokenOf(v))
	f.line("Token ID", jtiOf(v))
	f.line("过期时间", fmtTime(firstPresent(m, "expires_at", "expires", "expire_at", "expiry")))
	f.line("创建时间", fmtTime(firstPresent(m, "created_at", "created", "createdAt", "ctime")))
	f.flush()

	if f.count == 0 {
		writeJSON(w, v)
	}
	if tokenOf(v) == "" {
		fmt.Fprintln(w, "\n警告: 响应里没有 token 字段，请确认服务端返回结构。")
		return nil
	}
	fmt.Fprintf(w, "\n请把该 token 安全地转交给 %s，token 等同于口令。\n", username)
	return nil
}

// userList 调 GET /api/v1/admin/users，输出对齐的表格。
func userList(c *client, w io.Writer) error {
	v, err := c.get(apiPrefix + "/users")
	if err != nil {
		return err
	}
	arr, ok := findList(v, "users", "accounts", "members")
	if !ok {
		if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
			fmt.Fprintln(w, s)
			return nil
		}
		fmt.Fprintln(w, "没有可展示的用户列表，服务端返回：")
		writeJSON(w, v)
		return nil
	}

	header := []string{"用户名", "状态", "Token 数", "创建时间", "用户 ID"}
	rows := make([][]string, 0, len(arr))
	for _, e := range arr {
		r := toUserRow(e)
		rows = append(rows, []string{r.username, r.status, r.tokenCnt, r.createdAt, r.id})
	}
	printTable(w, header, rows)

	// 顶层带 total 时用服务端的计数，否则数本地行数。
	total := strconv.Itoa(len(rows))
	if m := asObject(v); m != nil {
		if s, ok := countOf(m, "total", "total_users", "user_count", "count"); ok {
			total = s
		}
	}
	fmt.Fprintf(w, "\n共 %s 个用户\n", total)
	return nil
}

// tokenIssue 调 POST /api/v1/admin/tokens 为已有用户签发新 token。
func tokenIssue(c *client, username string, w io.Writer) error {
	v, err := c.post(apiPrefix+"/tokens", map[string]any{"username": username})
	if err != nil {
		return err
	}
	m := flatten(asObject(v))
	token := tokenOf(v)

	fmt.Fprintf(w, "已为用户 %s 签发新 token\n", username)
	f := newFields(w)
	f.line("用户名", orDefault(str(m, "username", "name", "user"), username))
	f.line("Token ID", jtiOf(v))
	f.line("Token", token)
	f.line("过期时间", fmtTime(firstPresent(m, "expires_at", "expires", "expire_at", "expiry")))
	f.line("有效期", durationField(m))
	f.flush()

	if f.count <= 1 {
		writeJSON(w, v)
	}
	if token == "" {
		fmt.Fprintln(w, "\n警告: 响应里没有 token 字段，请确认服务端返回结构。")
		return nil
	}
	fmt.Fprintln(w, "\n旧 token 仍然有效，直到被吊销或过期。")
	return nil
}

// tokenRevoke 调 DELETE /api/v1/admin/tokens/<jti>。
func tokenRevoke(c *client, jti string, w io.Writer) error {
	v, err := c.del(apiPrefix + "/tokens/" + url.PathEscape(jti))
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "已吊销 token %s\n", jti)
	if s, ok := v.(string); ok && strings.TrimSpace(s) != "" && !strings.HasPrefix(s, "{") {
		fmt.Fprintln(w, strings.TrimSpace(s))
		return nil
	}
	m := asObject(v)
	if msg := str(m, "message", "detail", "msg"); msg != "" {
		fmt.Fprintln(w, msg)
	}
	return nil
}

// status 调 GET /api/v1/admin/stats，按固定七行输出核心统计。
func status(c *client, w io.Writer) error {
	v, err := c.get(apiPrefix + "/stats")
	if err != nil {
		return err
	}
	m := flatten(asObject(v))
	if m == nil {
		if s, ok := v.(string); ok {
			fmt.Fprintln(w, strings.TrimSpace(s))
			return nil
		}
		writeJSON(w, v)
		return nil
	}
	if len(m) == 0 {
		return fmt.Errorf("服务端没有返回任何统计字段")
	}

	fmt.Fprintln(w, "tunp2p-server 状态")
	f := newFields(w)
	matched := 0
	stat := func(keys ...string) string {
		if s, ok := countOf(m, keys...); ok {
			matched++
			return s
		}
		return "-"
	}
	f.line("在线连接数", stat("connections", "online_connections", "active_connections", "online", "clients", "connected"))
	f.line("房间数", stat("rooms", "room_count", "active_rooms"))
	f.line("用户数", stat("users", "user_count", "total_users", "registered_users"))
	f.line("封禁用户", stat("banned_users", "banned", "blocked_users", "disabled_users", "banned_count"))
	f.line("IP 封禁数", stat("banned_ips", "ip_bans", "blocked_ips", "ip_ban_count", "banned_ip_count"))
	f.line("最大房间数", stat("max_rooms", "room_limit", "max_room_count", "rooms_max", "max_active_rooms"))
	up := uptimeHM(m)
	if up != "-" {
		matched++
	}
	f.line("运行时长", up)
	f.flush()

	// 一个都没命中，说明服务端字段名不在候选里，把标量原样列出来便于排查。
	if matched == 0 {
		fmt.Fprintln(w, "\n未识别的返回结构，原始字段：")
		dumpScalars(w, m)
	}
	return nil
}

// uptimeHM 按 "Xh Xm" 输出运行时长，天折算进小时；服务端给了人类可读串就原样用。
func uptimeHM(m map[string]any) string {
	if s, ok := num(m, "uptime_seconds", "uptime_secs", "uptime", "seconds"); ok {
		d := time.Duration(s * float64(time.Second))
		if d < 0 {
			d = 0
		}
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	if s := str(m, "uptime", "uptime_human", "running_for"); s != "" {
		return s
	}
	return "-"
}

// durationField 处理 expires_in / ttl 这类以秒为单位的字段。
func durationField(m map[string]any) string {
	if s, ok := num(m, "expires_in", "ttl", "ttl_seconds", "valid_for_seconds"); ok {
		return humanDuration(s)
	}
	return str(m, "valid_for", "ttl_human")
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// printTable 输出列宽自适应的纯文本表格，全空列会被丢掉。
func printTable(w io.Writer, header []string, rows [][]string) {
	keep := make([]int, 0, len(header))
	for i := range header {
		empty := len(rows) == 0
		for _, r := range rows {
			if strings.TrimSpace(at(r, i)) != "" {
				empty = false
				break
			}
		}
		if !empty {
			keep = append(keep, i)
		}
	}
	if len(keep) == 0 {
		for i := range header {
			keep = append(keep, i)
		}
	}

	cells := func(src []string) []string {
		out := make([]string, len(keep))
		for j, i := range keep {
			out[j] = at(src, i)
		}
		return out
	}

	widths := make([]int, len(keep))
	head := cells(header)
	for j := range widths {
		widths[j] = displayWidth(head[j])
	}
	shown := make([][]string, 0, len(rows))
	for _, r := range rows {
		row := cells(r)
		for j, c := range row {
			if n := displayWidth(c); n > widths[j] {
				widths[j] = n
			}
		}
		shown = append(shown, row)
	}

	fmt.Fprintln(w, strings.Join(headerOf(head, widths), "  "))
	if len(shown) == 0 {
		fmt.Fprintln(w, "（暂无用户）")
		return
	}
	for _, r := range shown {
		parts := make([]string, len(r))
		for j, c := range r {
			if j == len(r)-1 {
				parts[j] = c
			} else {
				parts[j] = pad(c, widths[j])
			}
		}
		fmt.Fprintln(w, strings.Join(parts, "  "))
	}
}

func headerOf(head []string, widths []int) []string {
	parts := make([]string, len(head))
	for j, h := range head {
		if j == len(head)-1 {
			parts[j] = h
		} else {
			parts[j] = pad(h, widths[j])
		}
	}
	return parts
}

func at(r []string, i int) string {
	if i < len(r) {
		return r[i]
	}
	return ""
}
