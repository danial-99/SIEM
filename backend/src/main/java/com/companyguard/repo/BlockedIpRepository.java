package com.companyguard.repo;

import com.companyguard.domain.BlockedIp;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;

public interface BlockedIpRepository extends JpaRepository<BlockedIp, Long> {
    List<BlockedIp> findAllByOrderByCreatedAtDesc();
    Optional<BlockedIp> findFirstByIpAndActiveTrue(String ip);
    long countByActiveTrue();
}
