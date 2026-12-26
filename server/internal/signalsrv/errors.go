package signalsrv

import "tunp2p/server/internal/signaling"

// messages is §8's table, verbatim. The phrases are what the user reads in the
// shell, so they live here and nowhere else: a code this server can return
// without a row below would reach the UI as an empty string.
var messages = map[string]string{
	signaling.CodeBadFrame:         "信令帧格式不正确",
	signaling.CodeUnknownType:      "不支持的信令指令",
	signaling.CodeInvalidArgument:  "参数不合法",
	signaling.CodeAuthRequired:     "请先登录",
	signaling.CodeAuthFailed:       "用户名或密码不正确",
	signaling.CodeAuthExpired:      "登录状态已过期，请重新登录",
	signaling.CodePermissionDenied: "没有权限执行该操作",
	signaling.CodePSKMismatch:      "PSK 校验失败",
	signaling.CodeBanned:           "你已被房主移出房间",
	signaling.CodeRoomNotFound:     "房间不存在或邀请码错误",
	signaling.CodeNotInRoom:        "当前不在任何房间",
	signaling.CodeAlreadyInRoom:    "已经在一个房间里，请先离开",
	signaling.CodeRoomFull:         "房间人数已满",
	signaling.CodeMemberOffline:    "对方当前不在线",
	signaling.CodeRelayDisabled:    "该房间未开启中继",
	signaling.CodeRateLimited:      "中继流量超限",
	signaling.CodeFrameTooLarge:    "中继帧过大",
	signaling.CodeInternal:         "信令服务异常",
}

// failure builds the error body for a code. An unknown code still produces a
// valid frame, because the client keeps the code and only reads the message for
// display; losing the whole frame over a typo would be a worse outcome.
func failure(code string) *signaling.Failure {
	msg, ok := messages[code]
	if !ok {
		msg = messages[signaling.CodeInternal]
	}
	return &signaling.Failure{Code: code, Message: msg}
}
