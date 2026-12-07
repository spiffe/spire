package awskms

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReplicationQueueRetainsLatestRotationAndCleanup(t *testing.T) {
	queue := newReplicationQueue()
	queue.add(replicateRequest{spireKeyID: "x509-CA-A", keyArn: "original"})
	<-queue.ready
	inFlight := queue.pop()
	inFlight.supersededKeyArns = []string{"previous"}

	queue.add(replicateRequest{spireKeyID: "JWT-Signer-A", keyArn: "jwt"})
	for i := range 150 {
		queue.add(replicateRequest{spireKeyID: "x509-CA-A", keyArn: fmt.Sprintf("x509-%d", i)})
	}
	queue.retry(inFlight)

	<-queue.ready
	require.Equal(t, "jwt", queue.pop().keyArn)
	<-queue.ready
	current := queue.pop()
	require.Equal(t, "x509-149", current.keyArn)
	require.Len(t, current.supersededKeyArns, 151)
	require.Contains(t, current.supersededKeyArns, "original")
	require.Contains(t, current.supersededKeyArns, "previous")
	require.Empty(t, queue.ready)
}
