package kmipkit

// What the tests of package kmipkit_test look at inside the package.

// LiveHandlerArenas is how many arenas kept for the answers of handlers
// are not freed yet.
func LiveHandlerArenas() int64 { return liveHandlerArenas.Load() }
