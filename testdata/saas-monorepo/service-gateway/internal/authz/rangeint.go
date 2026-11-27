package authz

// rangeOverInt shows the Go 1.22 integer-range form; its variable is
// loop-owned just like the classic forms and per-iteration by default.
func rangeOverInt() {
	for i := range 3 {
		go func() {
			_ = i
		}()
	}
}
