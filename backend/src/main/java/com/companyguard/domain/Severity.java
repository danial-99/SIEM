package com.companyguard.domain;

/** Alert severity, mapped from Wazuh rule levels (0-15). */
public enum Severity {
    LOW, MEDIUM, HIGH, CRITICAL;

    public static Severity fromWazuhLevel(int level) {
        if (level >= 13) return CRITICAL;
        if (level >= 10) return HIGH;
        if (level >= 6) return MEDIUM;
        return LOW;
    }
}
