package com.companyguard.repo;

import com.companyguard.domain.Alert;
import com.companyguard.domain.AlertStatus;
import com.companyguard.domain.Severity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.time.Instant;
import java.util.Collection;
import java.util.List;

public interface AlertRepository extends JpaRepository<Alert, Long>, JpaSpecificationExecutor<Alert> {

    long countBySeverityAndStatusIn(Severity severity, Collection<AlertStatus> statuses);

    long countByTimestampAfter(Instant since);

    List<Alert> findTop8BySeverityInAndStatusInOrderByTimestampDesc(Collection<Severity> severities, Collection<AlertStatus> statuses);

    List<Alert> findByTimestampAfter(Instant since);

    long countByDeviceIdAndStatusIn(Long deviceId, Collection<AlertStatus> statuses);

    boolean existsByExternalId(String externalId);

    List<Alert> findByTimestampBetweenOrderByTimestampDesc(Instant from, Instant to, org.springframework.data.domain.Pageable page);
}
