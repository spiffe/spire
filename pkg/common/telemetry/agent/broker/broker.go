package broker

import (
	"github.com/spiffe/spire/pkg/common/telemetry"
)

// Call Counters (timing and success metrics)
// Allows adding labels in-code

// StartFirstX509SVIDUpdateLatency returns Latency metric
// for SubscribeToX509SVID API fetching the first update from cache.
func StartFirstX509SVIDUpdateLatency(m telemetry.Metrics) *telemetry.Latency {
	return telemetry.StartLatencyMetric(m, telemetry.BrokerAPI, telemetry.SubscribeX509SVIDs, telemetry.FirstUpdate)
}

// End Call Counters

// Counters (literal increments, not call counters)

// IncrBrokerAPIConnectionCounter indicate Broker
// API connection (some connection is made, running total count)
func IncrBrokerAPIConnectionCounter(m telemetry.Metrics) {
	m.IncrCounter([]string{telemetry.BrokerAPI, telemetry.Connection}, 1)
}

// SetBrokerAPIConnectionGauge sets the number of active Broker API connections
func SetBrokerAPIConnectionGauge(m telemetry.Metrics, connections int32) {
	m.SetGauge([]string{telemetry.BrokerAPI, telemetry.Connections}, float32(connections))
}

// IncrReferenceResolutionCounter records a workload reference that resolved to
// selectors. mode distinguishes references the agent's own workload attestor
// resolved (telemetry.ResolutionModeAttested) from selectors the broker
// asserted and the agent accepted without attestation
// (telemetry.ResolutionModeAsserted). The asserted path does not run the
// workload attestor, so it is otherwise invisible to the attestation metrics.
//
// The calling broker's SPIFFE ID is deliberately not a label here — it is
// recorded in the audit log instead, to keep SPIFFE IDs out of metric
// cardinality.
func IncrReferenceResolutionCounter(m telemetry.Metrics, referenceType, mode string) {
	m.IncrCounterWithLabels(
		[]string{telemetry.BrokerAPI, telemetry.ReferenceResolution},
		1,
		[]telemetry.Label{
			{Name: telemetry.ReferenceType, Value: referenceType},
			{Name: telemetry.ResolutionMode, Value: mode},
		},
	)
}

// End Counters
