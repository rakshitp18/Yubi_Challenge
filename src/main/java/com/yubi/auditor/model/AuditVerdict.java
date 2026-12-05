package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public record AuditVerdict(
        @JsonProperty("call_id") String callId,
        @JsonProperty("agent_id") String agentId,
        @JsonProperty("action") Action action,
        @JsonProperty("max_severity") Severity maxSeverity,
        @JsonProperty("violations") List<Violation> violations,
        @JsonProperty("halted_at_idx") Integer haltedAtIdx,
        @JsonProperty("utterances_audited") int utterancesAudited,
        @JsonProperty("policy_version") String policyVersion,
        @JsonProperty("latency_us") long latencyUs,
        @JsonProperty("ledger_seq") int ledgerSeq,
        @JsonProperty("ledger_hash") String ledgerHash
) {
    public AuditVerdict {
        violations = violations == null ? List.of() : List.copyOf(violations);
        ledgerHash = ledgerHash == null ? "" : ledgerHash;
    }

    @JsonIgnore
    public Set<String> categories() {
        Set<String> out = new LinkedHashSet<>();
        for (Violation v : violations) {
            out.add(v.category());
        }
        return Set.copyOf(out);
    }

    public AuditVerdict withLedgerAndLatency(int seq, String hash, long latencyUs) {
        return new AuditVerdict(
                callId, agentId, action, maxSeverity, violations,
                haltedAtIdx, utterancesAudited, policyVersion,
                latencyUs, seq, hash
        );
    }
}
