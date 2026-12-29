package main

import "time"

func double(n int) int {
	return n * 2
}

// cart is the whole cart.
func cart(n int) map[string]int {
	return map[string]int{"items": double(n), "price": pricing(n)}
}

type checkoutT struct{ rate int }

func (c *checkoutT) total() int {
	sum := 0
	for _, x := range []int{1, 2, 3} {
		sum += x * c.rate
	}
	return sum
}

func checkout() int {
	return (&checkoutT{rate: 2}).total()
}

func pricing(n int) int {
	base := n + 1
	extra := base + 1
	return extra
}

func slow() int {
	time.Sleep(300 * time.Millisecond)
	return 1
}

// handler makes, at startup, a closure that requests run.
func handler(prefix string) func(n int) string {
	return func(n int) string {
		return prefix + string(rune('0'+n))
	}
}

var label = handler("n=")

var rate = setup()

func setup() int {
	return 7
}

func init() {
	_ = rate
}

type box[T any] struct{ v T }

func (b *box[T]) get() T { return b.v }
