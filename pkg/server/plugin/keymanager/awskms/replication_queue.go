package awskms

import "sync"

type replicationQueue struct {
	mu      sync.Mutex
	pending map[string]replicateRequest
	order   []string
	ready   chan struct{}
}

func newReplicationQueue() *replicationQueue {
	return &replicationQueue{
		pending: make(map[string]replicateRequest),
		ready:   make(chan struct{}, 1),
	}
}

func (q *replicationQueue) add(req replicateRequest) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if previous, ok := q.pending[req.spireKeyID]; ok {
		previous.supersededKeyArns = append(previous.supersededKeyArns, previous.keyArn)
		req.supersededKeyArns = append(req.supersededKeyArns, previous.supersededKeyArns...)
	}
	q.put(req)
}

func (q *replicationQueue) retry(req replicateRequest) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if latest, ok := q.pending[req.spireKeyID]; ok {
		latest.supersededKeyArns = append(latest.supersededKeyArns, req.supersededKeyArns...)
		latest.supersededKeyArns = append(latest.supersededKeyArns, req.keyArn)
		req = latest
	}
	q.put(req)
}

func (q *replicationQueue) put(req replicateRequest) {
	wasEmpty := len(q.order) == 0
	if _, ok := q.pending[req.spireKeyID]; !ok {
		q.order = append(q.order, req.spireKeyID)
	}
	q.pending[req.spireKeyID] = req
	if wasEmpty {
		q.signalReady()
	}
}

func (q *replicationQueue) pop() replicateRequest {
	q.mu.Lock()
	defer q.mu.Unlock()

	keyID := q.order[0]
	q.order[0] = ""
	q.order = q.order[1:]
	req := q.pending[keyID]
	delete(q.pending, keyID)
	q.signalReady()
	return req
}

func (q *replicationQueue) signalReady() {
	if len(q.order) > 0 {
		select {
		case q.ready <- struct{}{}:
		default:
		}
	}
}
