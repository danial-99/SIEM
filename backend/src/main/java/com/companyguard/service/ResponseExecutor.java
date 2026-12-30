package com.companyguard.service;

import com.companyguard.domain.Device;

/**
 * Carries out response actions. Phase 1 uses {@link DemoResponseExecutor};
 * Phase 6 adds a LIVE implementation that calls the Wazuh active-response API and the firewall.
 */
public interface ResponseExecutor {
    String mode();

    Result isolate(Device device);

    Result unisolate(Device device);

    Result blockIp(String ip, String enforcedOn);

    Result unblockIp(String ip, String enforcedOn);

    Result scan(Device device);

    record Result(boolean success, String message) {}
}
