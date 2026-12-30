package com.companyguard.repo;

import com.companyguard.domain.Device;
import com.companyguard.domain.DeviceStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface DeviceRepository extends JpaRepository<Device, Long> {
    long countByStatus(DeviceStatus status);
    Optional<Device> findByIpAddress(String ip);

    Optional<Device> findByWazuhAgentId(String agentId);

    Optional<Device> findByHostnameIgnoreCase(String hostname);
}
