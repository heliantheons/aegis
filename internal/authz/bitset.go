package authz

// bitSet 紧凑位图：<= 128 位完全内联在栈上（零堆分配），超过 128 位自动溢出到 extra。
type bitSet struct {
	lo    uint64
	hi    uint64
	extra []uint64
}

func (b *bitSet) set(idx int) {
	if idx < 0 {
		return
	}
	if idx < 64 {
		b.lo |= uint64(1) << idx
		return
	}
	if idx < 128 {
		b.hi |= uint64(1) << (idx - 64)
		return
	}
	word := (idx - 128) / 64
	bit := (idx - 128) % 64
	if word >= len(b.extra) {
		grown := make([]uint64, word+1)
		copy(grown, b.extra)
		b.extra = grown
	}
	b.extra[word] |= uint64(1) << bit
}

func (b bitSet) isZero() bool {
	if b.lo != 0 || b.hi != 0 {
		return false
	}
	for _, w := range b.extra {
		if w != 0 {
			return false
		}
	}
	return true
}

func (b bitSet) intersects(other bitSet) bool {
	if (b.lo&other.lo) != 0 || (b.hi&other.hi) != 0 {
		return true
	}
	n := min(len(b.extra), len(other.extra))
	for i := range n {
		if (b.extra[i] & other.extra[i]) != 0 {
			return true
		}
	}
	return false
}

func (b *bitSet) or(other bitSet) {
	b.lo |= other.lo
	b.hi |= other.hi
	if len(other.extra) == 0 {
		return
	}
	if len(other.extra) > len(b.extra) {
		grown := make([]uint64, len(other.extra))
		copy(grown, b.extra)
		b.extra = grown
	}
	for i, w := range other.extra {
		b.extra[i] |= w
	}
}
