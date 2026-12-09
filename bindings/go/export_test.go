package kmipkit

// What the tests of package kmipkit_test look at inside the package.

// LiveHandlerArenas is how many arenas kept for the answers of handlers
// are not freed yet.
func LiveHandlerArenas() int64 { return liveHandlerArenas.Load() }

// SetHandlerPanicked replaces what logs the panic of a handler's function;
// it returns the function that puts the previous one back.
func SetHandlerPanicked(logged func(value any, stack []byte)) (restore func()) {
	previous := handlerPanicked
	handlerPanicked = logged
	return func() { handlerPanicked = previous }
}
