package api

// OpenSignins is the number of attempts that haven't ended, for tests.
func (a *API) OpenSignins() int {
	a.signins.mu.Lock()
	defer a.signins.mu.Unlock()
	return len(a.signins.all)
}
