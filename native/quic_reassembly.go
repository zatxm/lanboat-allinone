package native

import (
	"bytes"
	"errors"
	"math/bits"
	"sync"
)

const quicReceivePageSize = 4 << 10

type quicReceivePage struct {
	data     [quicReceivePageSize]byte
	received [quicReceivePageSize / 64]uint64
	end      int
}

var quicReceivePages = sync.Pool{New: func() any { return new(quicReceivePage) }}

func takeQUICReceivePage() *quicReceivePage {
	p := quicReceivePages.Get().(*quicReceivePage)
	clear(p.received[:])
	p.end = 0
	return p
}

func quicByteMask(start, end int) uint64 {
	return (^uint64(0) >> (64 - (end - start))) << (start % 64)
}

func (p *quicReceivePage) put(offset int, data []byte) error {
	end := offset + len(data)
	overlapEnd := min(end, p.end)
	for pos := offset; pos < overlapEnd; {
		stop := min((pos|63)+1, overlapEnd)
		mask := quicByteMask(pos, stop)
		seen := p.received[pos/64] & mask
		if seen == mask {
			if !bytes.Equal(data[pos-offset:stop-offset], p.data[pos:stop]) {
				return errors.New("inconsistent overlapping QUIC data")
			}
		} else {
			for seen != 0 {
				at := (pos &^ 63) + bits.TrailingZeros64(seen)
				if data[at-offset] != p.data[at] {
					return errors.New("inconsistent overlapping QUIC data")
				}
				seen &= seen - 1
			}
		}
		pos = stop
	}
	copy(p.data[offset:end], data)
	for pos := offset; pos < end; {
		stop := min((pos|63)+1, end)
		p.received[pos/64] |= quicByteMask(pos, stop)
		pos = stop
	}
	p.end = max(p.end, end)
	return nil
}

// Allocate only pages that contain data. The receive windows bound storage
// independently of how many packets or gaps cover the same byte range.
type quicBuffer struct {
	position uint64
	front    *quicReceivePage
	ahead    map[uint64]*quicReceivePage
}

func (b *quicBuffer) put(offset uint64, data []byte) error {
	end := offset + uint64(len(data))
	if end < offset || end >= 1<<62 {
		return errors.New("QUIC stream offset overflow")
	}
	if end <= b.position {
		return nil
	}
	if offset < b.position {
		data = data[b.position-offset:]
		offset = b.position
	}
	for len(data) > 0 {
		index := offset / quicReceivePageSize
		within := int(offset % quicReceivePageSize)
		n := min(len(data), quicReceivePageSize-within)
		var page *quicReceivePage
		if index == b.position/quicReceivePageSize {
			if b.front == nil {
				b.front = takeQUICReceivePage()
			}
			page = b.front
		} else {
			page = b.ahead[index]
			if page == nil {
				page = takeQUICReceivePage()
				if b.ahead == nil {
					b.ahead = make(map[uint64]*quicReceivePage)
				}
				b.ahead[index] = page
			}
		}
		if err := page.put(within, data[:n]); err != nil {
			return err
		}
		data, offset = data[n:], offset+uint64(n)
	}
	return nil
}

func (b *quicBuffer) peek(limit int) []byte {
	if b.front == nil {
		return nil
	}
	start := int(b.position % quicReceivePageSize)
	end := start + min(limit, b.front.end-start)
	pos := start
	for pos < end {
		shift := pos % 64
		received := b.front.received[pos/64] >> shift
		n := bits.TrailingZeros64(^received)
		pos += n
		if n < 64-shift {
			break
		}
	}
	return b.front.data[start:min(pos, end)]
}

func (b *quicBuffer) advance(n int) {
	index := b.position / quicReceivePageSize
	within := int(b.position%quicReceivePageSize) + n
	b.position += uint64(n)
	if within == b.front.end {
		quicReceivePages.Put(b.front)
		b.front = nil
	}
	if within == quicReceivePageSize {
		b.front = b.ahead[index+1]
		delete(b.ahead, index+1)
	}
}

func (b *quicBuffer) read(dst []byte) int {
	n := 0
	for n < len(dst) {
		ready := b.peek(len(dst) - n)
		if len(ready) == 0 {
			break
		}
		n += copy(dst[n:], ready)
		b.advance(len(ready))
	}
	return n
}

func (b *quicBuffer) clear() {
	if b.front != nil {
		quicReceivePages.Put(b.front)
		b.front = nil
	}
	for _, page := range b.ahead {
		quicReceivePages.Put(page)
	}
	b.ahead = nil
}
