package com.wifinexus.access;

/**
 * Network-level access enforcement states, strictly separate from database
 * authorization intent (AUTHORIZED / BLOCKED).
 */
public enum EnforcementState {
    ENFORCEMENT_PENDING,
    ENFORCED_BLOCK,
    ENFORCED_ALLOW,
    ENFORCEMENT_FAILED,
    MONITORING_ONLY
}
