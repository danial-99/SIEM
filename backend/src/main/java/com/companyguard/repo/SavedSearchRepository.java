package com.companyguard.repo;

import com.companyguard.domain.SavedSearch;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.Optional;

public interface SavedSearchRepository extends JpaRepository<SavedSearch, Long> {

    @Query("select s from SavedSearch s where s.owner = :owner or s.shared = true order by lower(s.name)")
    List<SavedSearch> visibleTo(String owner);

    Optional<SavedSearch> findByOwnerAndName(String owner, String name);
}
