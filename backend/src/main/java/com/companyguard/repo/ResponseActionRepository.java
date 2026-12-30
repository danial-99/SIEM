package com.companyguard.repo;

import com.companyguard.domain.ResponseAction;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ResponseActionRepository extends JpaRepository<ResponseAction, Long> {
    Page<ResponseAction> findAllByOrderByCreatedAtDesc(Pageable pageable);
}
