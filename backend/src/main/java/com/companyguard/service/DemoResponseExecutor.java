package com.companyguard.service;

import com.companyguard.domain.Device;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/** Simulates actions: nothing leaves this application. */
@Component
@ConditionalOnProperty(prefix = "cg.response", name = "mode", havingValue = "DEMO", matchIfMissing = true)
public class DemoResponseExecutor implements ResponseExecutor {
    private static final Logger log = LoggerFactory.getLogger(DemoResponseExecutor.class);

    @Override public String mode() { return "DEMO"; }

    @Override
    public Result isolate(Device d) {
        log.info("[DEMO] would send Wazuh active-response 'firewall-drop all' to agent {} ({})", d.getWazuhAgentId(), d.getHostname());
        return new Result(true, "[DEMO] " + d.getHostname() + " isolated from the network (simulation). Only the Wazuh manager can still reach it.");
    }

    @Override
    public Result unisolate(Device d) {
        log.info("[DEMO] would remove isolation on agent {} ({})", d.getWazuhAgentId(), d.getHostname());
        return new Result(true, "[DEMO] " + d.getHostname() + " network access restored (simulation).");
    }

    @Override
    public Result blockIp(String ip, String enforcedOn) {
        log.info("[DEMO] would add {} to the block alias on {}", ip, enforcedOn);
        return new Result(true, "[DEMO] " + ip + " blocked on " + enforcedOn + " (simulation).");
    }

    @Override
    public Result unblockIp(String ip, String enforcedOn) {
        log.info("[DEMO] would remove {} from the block alias on {}", ip, enforcedOn);
        return new Result(true, "[DEMO] " + ip + " unblocked on " + enforcedOn + " (simulation).");
    }

    @Override
    public Result scan(Device d) {
        log.info("[DEMO] would trigger syscheck + rootcheck + vulnerability scan on agent {}", d.getWazuhAgentId());
        return new Result(true, "[DEMO] " + d.getHostname() + ": file integrity, rootkit and vulnerability scan started (simulation).");
    }
}
