package com.companyguard.repo;

import com.companyguard.domain.AppUser;
import com.companyguard.domain.Role;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface AppUserRepository extends JpaRepository<AppUser, Long> {
    Optional<AppUser> findByUsernameIgnoreCase(String username);
    long countByRoleAndActiveTrue(Role role);
}
