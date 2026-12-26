package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// apiPrefix 是 admin API 的公共路径前缀。
const apiPrefix = "/api/v1/admin"

// client 封装了对 admin API 的调用。token 是 login 换取后存在本地的 JWT，
// login 自身不需要 token，此时留空。
type client struct {
	addr  string
	token string
	http  *http.Client
}

func newClient(o *options) *client {
	return &client{
		addr:  normalizeAddr(o.addr),
		token: o.token,
		http:  &http.Client{Timeout: o.timeout},
	}
}

// normalizeAddr 允许 -addr 127.0.0.1:9001 这种省略 scheme 的写法。
func normalizeAddr(a string) string {
	a = strings.TrimSpace(a)
	a = strings.TrimRight(a, "/")
	if a == "" {
		a = defaultAddr
	}
	if !strings.Contains(a, "://") {
		a = "http://" + a
	}
	return a
}

// apiError 是 server 返回的非 2xx 响应，消息已尽力从 JSON 里提取。
type apiError struct {
	status int
	body   string
}

func (e *apiError) Error() string {
	msg := strings.TrimSpace(e.body)
	if msg == "" {
		msg = http.StatusText(e.status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.status, msg)
}

// get 请求并解码 JSON；无响应体时返回 nil。
func (c *client) get(path string) (any, error) {
	return c.call(http.MethodGet, path, nil)
}

// post 以 JSON 体请求并解码响应。
func (c *client) post(path string, body any) (any, error) {
	return c.call(http.MethodPost, path, body)
}

// del 请求并解码响应，管理端的 DELETE 一般也会回一个 JSON 摘要。
func (c *client) del(path string) (any, error) {
	return c.call(http.MethodDelete, path, nil)
}

func (c *client) call(method, path string, body any) (any, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("编码请求失败: %w", err)
		}
		reader = bytes.NewReader(b)
	}

	req, err := http.NewRequest(method, c.addr+path, reader)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败: %w", err)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接 %s 失败: %w", c.addr, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &apiError{status: resp.StatusCode, body: extractMessage(raw)}
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var v any
	if err := json.Unmarshal(trimmed, &v); err != nil {
		// 2xx 但回了非 JSON（例如纯文本 ok），原样交给上层打印。
		return string(trimmed), nil
	}
	return v, nil
}

// extractMessage 从错误响应里挑一句人能看懂的话。
func extractMessage(raw []byte) string {
	var v any
	if err := json.Unmarshal(bytes.TrimSpace(raw), &v); err != nil {
		return truncate(string(raw), 300)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return truncate(fmt.Sprint(v), 300)
	}
	if s := str(m, "error", "message", "detail", "msg", "reason"); s != "" {
		return s
	}
	return truncate(string(raw), 300)
}
