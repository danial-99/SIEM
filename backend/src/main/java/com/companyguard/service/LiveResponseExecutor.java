package com.companyguard.service;

import com.companyguard.domain.Device;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Placeholder for Phase 6. It refuses every action so that switching cg.response.mode to LIVE
 * before the Wazuh / firewall integration exists can never pretend an action happened.
 */
@Component
@ConditionalOnProperty(prefix = "cg.response", name = "mode", havingValue = "LIVE")
public class LiveResponseExecutor implements ResponseExecutor {
    private static final Result NOT_READY = new Result(false, "LIVE mode is not ready yet (Phase 6). No action was sent.");

    @Override public String mode() { return "LIVE"; }
    @Override public Result isolate(Device device) { return NOT_READY; }
    @Override public Result unisolate(Device device) { return NOT_READY; }
    @Override public Result blockIp(String ip, String enforcedOn) { return NOT_READY; }
    @Override public Result unblockIp(String ip, String enforcedOn) { return NOT_READY; }
    @Override public Result scan(Device device) { return NOT_READY; }
}
