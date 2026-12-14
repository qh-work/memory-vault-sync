package vault

// TopicView belongs to one sequential notes client. It holds no note bodies.
// Eviction means a client must read the current entry again before editing.
type TopicView struct {
	recent [32]struct{ topic, id string }
	next   int
}

func (v *TopicView) current(topic string) string {
	name := topicName(topic)
	for _, entry := range v.recent {
		if entry.topic == name {
			return entry.id
		}
	}
	return ""
}

func (v *TopicView) track(topic, id string) {
	name := topicName(topic)
	for i := range v.recent {
		if v.recent[i].topic == name {
			v.recent[i].id = id
			return
		}
	}
	v.recent[v.next].topic, v.recent[v.next].id = name, id
	v.next = (v.next + 1) % len(v.recent)
}

// Observe records a full entry actually returned by the compact interface.
// A hidden or abbreviated result must not be passed here.
func (v *TopicView) Observe(e Evidence) {
	if e.Local && !e.Older && e.Topic != "" && e.State == "current" {
		v.track(e.Topic, e.Record.ID)
	}
}

// Save allows creation or a change to the exact local version this client
// has read or written. A successful request-key replay needs no new write.
func (v *TopicView) Save(db *Vault, text string, labels Labels, request string) error {
	return db.saveNote(text, labels, request, v)
}
