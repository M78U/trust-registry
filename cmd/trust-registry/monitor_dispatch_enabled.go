//go:build maintainer

package main

import "io"

const monitorUsage = " | monitor-list | monitor-fetch | monitor-local | monitor-diff | monitor-add | monitor-history | monitor-verify | monitor-plan | monitor-run | monitor-compare-certificates | monitor-satl-plan | monitor-satl-match | monitor-purpose-evidence | monitor-seal-sample | monitor-batch-readiness | monitor-submission-export | monitor-submission-inspect"

func dispatchMonitor(args []string, out io.Writer) (bool, error) {
	switch args[0] {
	case "monitor-submission-export", "monitor-submission-inspect":
		return true, runMonitorSubmission(args, out)
	case "monitor-batch-readiness":
		return true, runMonitorBatchReadiness(args[1:], out)
	case "monitor-seal-sample":
		return true, runMonitorSealSample(args[1:], out)
	case "monitor-purpose-evidence":
		return true, runMonitorPurposeEvidence(args[1:], out)
	case "monitor-satl-plan", "monitor-satl-match":
		return true, runMonitorSATL(args, out)
	case "monitor-compare-certificates":
		return true, runMonitorCompareCertificates(args[1:], out)
	case "monitor-run":
		return true, runMonitorChecks(args[1:], out)
	case "monitor-add", "monitor-history", "monitor-verify", "monitor-plan":
		return true, runMonitorStore(args, out)
	case "monitor-list", "monitor-fetch", "monitor-local", "monitor-diff":
		return true, runSourceMonitor(args, out)
	default:
		return false, nil
	}
}
