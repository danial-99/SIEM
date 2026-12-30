package com.companyguard.service;

import com.companyguard.config.CgProperties;
import com.companyguard.domain.*;
import com.companyguard.repo.*;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Every disruptive action passes through here so the safety rules live in one place:
 * a reason is mandatory, protected assets and IPs are refused, and everything is audited and reversible.
 * Role checks (ADMIN for isolate/block, ANALYST for scan) are enforced on the controller.
 */
@Service
public class ResponseService {
    private final ResponseExecutor executor;
    private final DeviceRepository devices;
    private final BlockedIpRepository blocked;
    private final ResponseActionRepository actions;
    private final AuditService audit;
    private final CgProperties props;

    public ResponseService(ResponseExecutor executor, DeviceRepository devices, BlockedIpRepository blocked,
                           ResponseActionRepository actions, AuditService audit, CgProperties props) {
        this.executor = executor;
        this.devices = devices;
        this.blocked = blocked;
        this.actions = actions;
        this.audit = audit;
        this.props = props;
    }

    @Transactional
    public ResponseAction isolate(String actor, Long deviceId, String reason, Long alertId) {
        String why = requireReason(reason);
        Device d = device(deviceId);
        if (d.isProtectedAsset()) {
            refuse(actor, ActionType.ISOLATE, d.getHostname(), "Protected asset");
            throw ApiException.forbidden(d.getHostname() + " is a protected asset (SIEM/firewall/hypervisor) and cannot be isolated.");
        }
        if (d.getCategory() == DeviceCategory.FIREWALL || d.getCategory() == DeviceCategory.NETWORK) {
            throw ApiException.bad("Network devices cannot be isolated through an agent");
        }
        if (d.getStatus() == DeviceStatus.REMOVED || d.getStatus() == DeviceStatus.UNMONITORED) throw ApiException.conflict(d.getHostname() + " has no Wazuh agent");
        if (d.getStatus() == DeviceStatus.ISOLATED) throw ApiException.conflict(d.getHostname() + " is already isolated");
        ResponseAction a = start(ActionType.ISOLATE, d.getHostname(), actor, why, d.getId(), alertId);
        ResponseExecutor.Result r = executor.isolate(d);
        if (r.success()) d.setStatus(DeviceStatus.ISOLATED);
        return finish(a, r);
    }

    @Transactional
    public ResponseAction unisolate(String actor, Long deviceId, String reason) {
        String why = requireReason(reason);
        Device d = device(deviceId);
        if (d.getStatus() != DeviceStatus.ISOLATED) throw ApiException.conflict(d.getHostname() + " is not isolated");
        ResponseAction a = start(ActionType.UNISOLATE, d.getHostname(), actor, why, d.getId(), null);
        ResponseExecutor.Result r = executor.unisolate(d);
        if (r.success()) d.setStatus(DeviceStatus.ACTIVE);
        return finish(a, r);
    }

    @Transactional
    public ResponseAction scan(String actor, Long deviceId, String reason, Long alertId) {
        String why = requireReason(reason);
        Device d = device(deviceId);
        if (d.getWazuhAgentId() == null) throw ApiException.bad(d.getHostname() + " has no Wazuh agent, so it cannot be scanned");
        if (d.getStatus() == DeviceStatus.DISCONNECTED || d.getStatus() == DeviceStatus.REMOVED || d.getStatus() == DeviceStatus.UNMONITORED) throw ApiException.conflict(d.getHostname() + " is currently disconnected");
        ResponseAction a = start(ActionType.SCAN, d.getHostname(), actor, why, d.getId(), alertId);
        return finish(a, executor.scan(d));
    }

    @Transactional
    public ResponseAction blockIp(String actor, String rawIp, String reason, Long alertId) {
        String why = requireReason(reason);
        String ip = rawIp == null ? "" : rawIp.trim();
        if (!IpRules.isIpLiteral(ip)) throw ApiException.bad("Enter a valid IP address (for example 203.0.113.7)");
        List<String> protectedIps = props.getResponse().getProtectedIps();
        if (IpRules.isPrivateOrSpecial(ip) || IpRules.matchesAny(ip, protectedIps)) {
            refuse(actor, ActionType.BLOCK_IP, ip, "Protected IP");
            throw ApiException.forbidden(ip + " is on the protected list (SIEM, gateway, DNS or hypervisor) and cannot be blocked.");
        }
        devices.findByIpAddress(ip).filter(Device::isProtectedAsset).ifPresent(d -> {
            refuse(actor, ActionType.BLOCK_IP, ip, "IP of protected asset " + d.getHostname());
            throw ApiException.forbidden(ip + " is the IP of protected asset " + d.getHostname());
        });
        if (blocked.findFirstByIpAndActiveTrue(ip).isPresent()) throw ApiException.conflict(ip + " is already blocked");
        String on = props.getResponse().getBlockEnforcedOn();
        ResponseAction a = start(ActionType.BLOCK_IP, ip, actor, why, null, alertId);
        ResponseExecutor.Result r = executor.blockIp(ip, on);
        if (r.success()) blocked.save(new BlockedIp(ip, why, actor, on));
        return finish(a, r);
    }

    @Transactional
    public ResponseAction unblockIp(String actor, Long blockId, String reason) {
        String why = requireReason(reason);
        BlockedIp b = blocked.findById(blockId).filter(BlockedIp::isActive)
                .orElseThrow(() -> ApiException.notFound("Active block"));
        ResponseAction a = start(ActionType.UNBLOCK_IP, b.getIp(), actor, why, null, null);
        ResponseExecutor.Result r = executor.unblockIp(b.getIp(), b.getEnforcedOn());
        if (r.success()) b.remove(actor);
        return finish(a, r);
    }

    public Page<ResponseAction> history(int page, int size) {
        return actions.findAllByOrderByCreatedAtDesc(PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 200)));
    }

    public List<BlockedIp> blockedIps() {
        return blocked.findAllByOrderByCreatedAtDesc();
    }

    public String mode() { return executor.mode(); }

    private ResponseAction start(ActionType type, String target, String actor, String reason, Long deviceId, Long alertId) {
        ResponseAction a = new ResponseAction(type, target, actor, reason, executor.mode());
        a.setDeviceId(deviceId);
        a.setAlertId(alertId);
        return actions.save(a);
    }

    private ResponseAction finish(ResponseAction a, ResponseExecutor.Result r) {
        a.finish(r.success() ? ActionStatus.COMPLETED : ActionStatus.FAILED, r.message());
        audit.record(a.getRequestedBy(), "ACTION_" + a.getType(),
                a.getTarget() + " | reason: " + a.getReason() + " | " + r.message(), r.success());
        return actions.save(a);
    }

    private void refuse(String actor, ActionType type, String target, String why) {
        audit.record(actor, "ACTION_REFUSED", type + " " + target + ": " + why, false);
    }

    private Device device(Long id) {
        return devices.findById(id).orElseThrow(() -> ApiException.notFound("Device"));
    }

    private static String requireReason(String reason) {
        if (reason == null || reason.trim().length() < 5) throw ApiException.bad("A reason is required (at least 5 characters)");
        String r = reason.trim();
        return r.length() > 300 ? r.substring(0, 300) : r;
    }
}
