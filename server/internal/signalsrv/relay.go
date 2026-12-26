package signalsrv

import (
	"encoding/base64"
	"time"

	"tunp2p/server/internal/signaling"
)

// handleRelaySend is the whole of §6: look up the target, hand the payload over
// unchanged, and report the sender's id as the server knows it.
//
// One hop is structural rather than checked. The only frame this function emits
// is `relay_recv`, and `relay_recv` is never an input to it, so a frame cannot
// traverse the server twice no matter what the sender does with the bytes.
//
// The response is deliberately absent on success: the client's SendRelay does not
// register a request future, so an ack would be discarded traffic on the hottest
// path in the protocol.
func (s *Server) handleRelaySend(cn *session, env signaling.Envelope) {
	var req signaling.RelaySendReq
	if !s.body(cn, env, &req) {
		return
	}
	if req.To == "" || !validMemberID(req.To) {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	if req.To == cn.memberID {
		// Relaying to yourself would let one socket measure the server's own
		// queue and eat its own bandwidth; the direct path exists for that.
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	raw, code := decodeBase64Frame(req.Frame)
	if code != "" {
		cn.fail(env.ID, code)
		return
	}
	// Charged before routing, so a session that floods an offline target is still
	// rate limited instead of getting a free stream of member_offline frames.
	if !cn.chargeRelay(len(raw)) {
		cn.fail(env.ID, signaling.CodeRateLimited)
		return
	}
	target, code := s.rooms.route(cn.memberID, req.To)
	if code != "" {
		cn.fail(env.ID, code)
		return
	}
	if !target.push(signaling.TypeRelayRecv, signaling.RelayRecvReq{From: cn.memberID, Frame: req.Frame}) {
		// The target's queue is full. Nothing to tell the sender: the data plane
		// treats a missing packet as a reason to re-probe the direct path, and a
		// per-packet error frame would only add traffic to a saturated link.
		return
	}
	cn.resetErrors()
	s.relayFrames.Add(1)
}

// chargeRelay applies §6's per-connection budget: 2 MiB/s and 2000 frames/s.
//
// The window is this session's, touched only by its own read goroutine, so no
// lock is needed and a burst against one peer cannot spend another's budget.
func (cn *session) chargeRelay(size int) bool {
	now := time.Now()
	if now.Sub(cn.relayWindow) >= time.Second {
		cn.relayWindow = now
		cn.relayBytes = 0
		cn.relayFrames = 0
	}
	cn.relayBytes += size
	cn.relayFrames++
	return cn.relayBytes <= cn.srv.cfg.RelayBytesPerSecond && cn.relayFrames <= cn.srv.cfg.RelayFramesPerSecond
}

// decodeBase64Frame is the one place the server looks inside a relay payload, and
// it is where §6's two distinct refusals are separated: a body that is not
// base64 at all is a malformed frame, a decodable one that is too big or empty is
// the size error the data plane can act on.
func decodeBase64Frame(b64 string) ([]byte, string) {
	raw, err := signaling.FrameBytes(b64)
	if err == nil {
		return raw, ""
	}
	decoded, decErr := base64.StdEncoding.DecodeString(b64)
	switch {
	case decErr != nil:
		return nil, signaling.CodeBadFrame
	case len(decoded) == 0:
		// An empty payload is not an oversized one: §6's frame is a whole UDP
		// packet, and a zero-length one means the sender is not speaking our
		// protocol rather than that it broke a limit the data plane can react to.
		return nil, signaling.CodeBadFrame
	default:
		return nil, signaling.CodeFrameTooLarge
	}
}
