package dpi

// Match 在载荷中匹配签名，返回首个高置信度匹配
func Match(payload []byte, sigs []Sig) *Sig {
	for i := range sigs {
		s := &sigs[i]
		if matchSig(payload, s) {
			return s
		}
	}
	return nil
}

// MatchAll 返回所有匹配的签名（用于调试或组合判断）
func MatchAll(payload []byte, sigs []Sig) []*Sig {
	var out []*Sig
	for i := range sigs {
		s := &sigs[i]
		if matchSig(payload, s) {
			out = append(out, s)
		}
	}
	return out
}

func matchSig(payload []byte, s *Sig) bool {
	offset := s.Offset
	if offset < 0 {
		offset = 0
	}
	if len(s.AltPattern) > 0 {
		for _, pat := range s.AltPattern {
			if len(pat) == 0 {
				continue
			}
			if offset+len(pat) <= len(payload) && bytesEqual(payload[offset:offset+len(pat)], pat) {
				return true
			}
		}
		return false
	}
	if len(s.Pattern) == 0 {
		return false
	}
	if offset+len(s.Pattern) > len(payload) {
		return false
	}
	return bytesEqual(payload[offset:offset+len(s.Pattern)], s.Pattern)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
