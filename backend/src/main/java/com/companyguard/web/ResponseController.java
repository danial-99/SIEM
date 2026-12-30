package com.companyguard.web;

import com.companyguard.config.CgProperties;
import com.companyguard.repo.AuditEntryRepository;
import com.companyguard.service.DashboardService;
import com.companyguard.service.ResponseService;
import com.companyguard.wazuh.WazuhClient;
import com.companyguard.web.Dtos.*;
import jakarta.validation.Valid;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api")
public class ResponseController {
    private final ResponseService response;
    private final DashboardService dashboard;
    private final AuditEntryRepository audit;
    private final CgProperties props;
    private final WazuhClient wazuh;
    private final com.companyguard.service.DataMode dataMode;

    public ResponseController(ResponseService response, DashboardService dashboard,
                              AuditEntryRepository audit, CgProperties props, WazuhClient wazuh,
                              com.companyguard.service.DataMode dataMode) {
        this.response = response;
        this.dashboard = dashboard;
        this.audit = audit;
        this.props = props;
        this.wazuh = wazuh;
        this.dataMode = dataMode;
    }

    @GetMapping("/dashboard")
    public DashboardService.Summary dashboard() {
        return dashboard.summary();
    }

    @GetMapping("/system")
    public SystemInfo system() {
        return new SystemInfo(response.mode(), props.getDemo().isEnabled() && !dataMode.isLive(), dataMode.isLive(),
                props.getResponse().getProtectedIps(), props.getResponse().getBlockEnforcedOn());
    }

    @GetMapping("/system/wazuh")
    public WazuhClient.Status wazuh() {
        return wazuh.status();
    }

    @GetMapping("/system/wazuh/agents")
    @org.springframework.security.access.prepost.PreAuthorize("hasRole('ADMIN')")
    public List<WazuhClient.Agent> wazuhAgents() throws Exception {
        return wazuh.agents();
    }

    @GetMapping("/blocked-ips")
    public List<BlockedIpDto> blocked() {
        return response.blockedIps().stream().map(BlockedIpDto::of).toList();
    }

    @PostMapping("/blocked-ips")
    @PreAuthorize("hasRole('ADMIN')")
    public ActionDto block(Authentication a, @Valid @RequestBody BlockIpRequest req) {
        return ActionDto.of(response.blockIp(a.getName(), req.ip(), req.reason(), req.alertId()));
    }

    @PostMapping("/blocked-ips/{id}/unblock")
    @PreAuthorize("hasRole('ADMIN')")
    public ActionDto unblock(Authentication a, @PathVariable Long id, @Valid @RequestBody ActionRequest req) {
        return ActionDto.of(response.unblockIp(a.getName(), id, req.reason()));
    }

    @GetMapping("/actions")
    public PageDto<ActionDto> actions(@RequestParam(defaultValue = "0") int page,
                                      @RequestParam(defaultValue = "50") int size) {
        return PageDto.of(response.history(page, size), ActionDto::of);
    }

    @GetMapping("/audit")
    @PreAuthorize("hasRole('ADMIN')")
    public PageDto<AuditDto> audit(@RequestParam(defaultValue = "0") int page,
                                   @RequestParam(defaultValue = "100") int size) {
        var p = audit.findAllByOrderByTimestampDesc(PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 500)));
        return PageDto.of(p, AuditDto::of);
    }
}
