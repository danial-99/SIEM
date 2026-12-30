package com.companyguard.repo;

import com.companyguard.domain.EnrollmentToken;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface EnrollmentTokenRepository extends JpaRepository<EnrollmentToken, Long> {
    Optional<EnrollmentToken> findByTokenId(String tokenId);

    List<EnrollmentToken> findAllByOrderByCreatedAtDesc();

    Optional<EnrollmentToken> findFirstByDeviceNameIgnoreCaseAndRevokedAtIsNullOrderByCreatedAtDesc(String deviceName);

    List<EnrollmentToken> findByDeviceNameIgnoreCaseAndRevokedAtIsNull(String deviceName);
}
