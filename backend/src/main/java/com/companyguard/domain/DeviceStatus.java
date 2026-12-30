package com.companyguard.domain;

/**
 * REMOVED: the Wazuh agent and its key were deleted (offboarding, lost or reinstalled device). Kept for history.
 * UNMONITORED: entered by hand, no agent yet. It becomes ACTIVE when an agent with the same name enrolls.
 */
public enum DeviceStatus { ACTIVE, DISCONNECTED, ISOLATED, REMOVED, UNMONITORED }
