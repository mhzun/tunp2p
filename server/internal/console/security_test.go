package console

import (
	"bytes"
	"testing"
	"time"
)

// The captcha and the lockout are the only things between /admin and a scripted
// password guesser, so their guarantees are asserted rather than assumed.

func TestCaptchaAnswerWorksOnce(t *testing.T) {
	c := NewCaptcha([]byte("test-secret"))
	id, _, answer := c.New()
	if !c.Verify(id, answer) {
		t.Fatal("正确答案没通过校验")
	}
	if c.Verify(id, answer) {
		t.Fatal("同一道题能重复用：一张图就是一次次口令尝试的通行证")
	}
}

func TestCaptchaRejectsWrongAndForeignID(t *testing.T) {
	c := NewCaptcha([]byte("test-secret"))
	id, _, _ := c.New()
	if c.Verify(id, "not-the-answer") {
		t.Fatal("错答案通过了")
	}
	if c.Verify("0000000000000000", "12") {
		t.Fatal("伪造的 id 通过了")
	}
}

func TestCaptchaIsPerServerSecret(t *testing.T) {
	a := NewCaptcha([]byte("secret-a"))
	b := NewCaptcha([]byte("secret-b"))
	id, _, answer := a.New()
	if b.Verify(id, answer) {
		t.Fatal("换一把签名密钥还能验过，等于答案没有绑定实例")
	}
}

func TestLimiterLocksAfterThreshold(t *testing.T) {
	l := newLimiter()
	for i := 0; i < l.threshold-1; i++ {
		if l.Failure("1.2.3.4") {
			t.Fatalf("第 %d 次就锁了，阈值是 %d", i+1, l.threshold)
		}
	}
	if !l.Failure("1.2.3.4") {
		t.Fatal("到阈值该锁住")
	}
	if blocked, wait := l.Blocked("1.2.3.4"); !blocked || wait <= 0 {
		t.Fatalf("锁没生效: blocked=%v wait=%v", blocked, wait)
	}
	if blocked, _ := l.Blocked("5.6.7.8"); blocked {
		t.Fatal("锁串到别的 IP 上了")
	}
}

func TestLimiterSuccessClearsHistory(t *testing.T) {
	l := newLimiter()
	l.Failure("9.9.9.9")
	l.Failure("9.9.9.9")
	l.Success("9.9.9.9")
	for i := 0; i < l.threshold-1; i++ {
		if l.Failure("9.9.9.9") {
			t.Fatalf("成功登录没有清零失败计数（第 %d 次）", i+1)
		}
	}
}

func TestLimiterWindowExpires(t *testing.T) {
	l := newLimiter()
	l.threshold = 2
	l.fails["1.1.1.1"] = []time.Time{time.Now().Add(-l.window - time.Minute)}
	if l.Failure("1.1.1.1") {
		t.Fatal("窗口外的旧失败不该还算数")
	}
}

func TestDrawProblemIsReadableSVG(t *testing.T) {
	svg := drawProblem(7, 4, "+", 11)
	if !bytes.Contains([]byte(svg), []byte("<svg")) {
		t.Fatal("不是 SVG")
	}
	DataURI(svg)
}
