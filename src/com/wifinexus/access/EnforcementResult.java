package com.wifinexus.access;

import java.sql.Timestamp;

public final class EnforcementResult {

    public static final String MSG_AUTHORIZED_PERMITTED =
            "AUTHORIZED – NETWORK ENFORCEMENT SUCCESSFUL";
    public static final String MSG_UNAUTHORIZED_DENIED =
            "UNAUTHORIZED – NETWORK ENFORCEMENT SUCCESSFUL";
    public static final String MSG_MONITORING_ONLY =
            "MONITORING ONLY – NETWORK ENFORCEMENT NOT SUPPORTED";
    public static final String MSG_ENFORCEMENT_FAILED =
            "NETWORK ENFORCEMENT FAILED";

    public final EnforcementState state;
    public final AccessControlMode mode;
    public final boolean verified;
    public final String displayStatus;
    public final String apResponse;
    public final String errorDetails;
    public final Timestamp timestamp;

    public EnforcementResult(EnforcementState state, AccessControlMode mode,
                             boolean verified, String displayStatus,
                             String apResponse, String errorDetails) {
        this.state = state;
        this.mode = mode;
        this.verified = verified;
        this.displayStatus = displayStatus;
        this.apResponse = apResponse;
        this.errorDetails = errorDetails;
        this.timestamp = new Timestamp(System.currentTimeMillis());
    }

    public static EnforcementResult enforcedAllow(AccessControlMode mode, String apResponse) {
        return new EnforcementResult(
                EnforcementState.ENFORCED_ALLOW, mode, true,
                MSG_AUTHORIZED_PERMITTED, apResponse, null
        );
    }

    public static EnforcementResult enforcedBlock(AccessControlMode mode, String apResponse) {
        return new EnforcementResult(
                EnforcementState.ENFORCED_BLOCK, mode, true,
                MSG_UNAUTHORIZED_DENIED, apResponse, null
        );
    }

    public static EnforcementResult monitoringOnly(String apResponse, String reason) {
        return monitoringOnly(AccessControlMode.MONITORING_ONLY, apResponse, reason);
    }

    public static EnforcementResult monitoringOnly(AccessControlMode mode, String apResponse, String reason) {
        return new EnforcementResult(
                EnforcementState.MONITORING_ONLY, mode, false,
                MSG_MONITORING_ONLY, apResponse, reason
        );
    }

    public static EnforcementResult failed(AccessControlMode mode, String apResponse, String errorDetails) {
        return new EnforcementResult(
                EnforcementState.ENFORCEMENT_FAILED, mode, false,
                MSG_ENFORCEMENT_FAILED, apResponse, errorDetails
        );
    }
}
