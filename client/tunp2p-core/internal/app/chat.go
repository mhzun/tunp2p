package app

import (
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"tunp2p/core/internal/httpapi"
)

// maxChatRunes bounds one line. The data plane caps a frame, and a message that
// had to be split would arrive as two unrelated lines; the frontend has no
// reassembly step.
const maxChatRunes = 1000

// chatLog is the room transcript, kept in memory only.
//
// Nothing writes it to disk: a chat history is the kind of file that ends up in a
// support bundle, and the contract only ever asks for the last screenful.
type chatLog struct {
	mu    sync.Mutex
	limit int
	lines []httpapi.ChatMessage
	seq   uint64
}

func newChatLog(limit int) *chatLog {
	if limit <= 0 {
		limit = maxChatLines
	}
	return &chatLog{limit: limit}
}

// add records one line from a member and returns it.
func (c *chatLog) add(from, fromName, text string) httpapi.ChatMessage {
	return c.append(httpapi.ChatMessage{
		From:     from,
		FromName: fromName,
		Text:     text,
	})
}

// addSystem records one line the core generated. It carries no sender, which is
// what makes the frontend render it inline instead of under an avatar.
func (c *chatLog) addSystem(text string) httpapi.ChatMessage {
	return c.append(httpapi.ChatMessage{Text: text, System: true})
}

func (c *chatLog) append(msg httpapi.ChatMessage) httpapi.ChatMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	msg.ID = fmt.Sprintf("C-%d", c.seq)
	msg.TS = time.Now().Unix()
	c.lines = append(c.lines, msg)
	if over := len(c.lines) - c.limit; over > 0 {
		// Dropping from the front keeps the ids monotonic, which matters because
		// the frontend dedupes by id and a reused id would erase a live line.
		c.lines = append([]httpapi.ChatMessage{}, c.lines[over:]...)
	}
	return msg
}

// last is the newest line, which is what the chat event carries.
func (c *chatLog) last() httpapi.ChatMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.lines) == 0 {
		return httpapi.ChatMessage{}
	}
	return c.lines[len(c.lines)-1]
}

// tail returns the newest limit lines in order.
func (c *chatLog) tail(limit int) []httpapi.ChatMessage {
	if limit <= 0 {
		limit = 100
	}
	if limit > maxChatLines {
		limit = maxChatLines
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	start := len(c.lines) - limit
	if start < 0 {
		start = 0
	}
	out := make([]httpapi.ChatMessage, len(c.lines)-start)
	copy(out, c.lines[start:])
	return out
}

// reset clears the transcript, which leaving a room does. The sequence is not
// rewound: a new room must not reuse the ids the frontend still holds.
func (c *chatLog) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = nil
}

// ChatHistory answers GET /api/chat/history.
func (e *Engine) ChatHistory(limit int) ([]httpapi.ChatMessage, error) {
	return e.chat.tail(limit), nil
}

// SendChat posts one line to the room.
//
// The text is stored and forwarded exactly as typed: escaping is the frontend's
// job and has already been verified there, and a core that rewrote it would make
// the sender's own bubble differ from what everyone else sees.
func (e *Engine) SendChat(text string) (httpapi.ChatMessage, error) {
	if e.stopped() {
		return httpapi.ChatMessage{}, errStopped
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return httpapi.ChatMessage{}, failf(400, "消息不能为空")
	}
	if utf8.RuneCountInString(text) > maxChatRunes {
		return httpapi.ChatMessage{}, failf(400, "消息太长，请分成几条发送")
	}
	link, err := e.firstLink()
	if err != nil {
		return httpapi.ChatMessage{}, err
	}
	if err := link.ep.BroadcastMessage(kindChat, text); err != nil {
		return httpapi.ChatMessage{}, err
	}
	msg := e.chat.add(e.selfIdentity(), e.nickname(), text)
	e.emit("chat", msg)
	return msg, nil
}

// sendNotice puts a line on everyone's chat panel that the core wrote rather
// than a member, such as a room-wide warning.
func (e *Engine) sendNotice(text string) {
	link, ok := e.currentLink()
	if !ok || link.ep == nil {
		return
	}
	if err := link.ep.BroadcastMessage(kindNotice, text); err != nil {
		e.log.Debug("notice not delivered", "err", err)
	}
}
