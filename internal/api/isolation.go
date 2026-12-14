package api

// MixesNotesAndMail tells the host when a single model could copy unrelated
// notes to a peer or turn an incoming message into a persistent record.
func (a *Access) MixesNotesAndMail() bool {
	return (a.allows("recall") || a.allows("remember")) && (a.allows("send") || a.allows("receive"))
}
