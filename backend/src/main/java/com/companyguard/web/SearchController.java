package com.companyguard.web;

import com.companyguard.domain.Role;
import com.companyguard.domain.SavedSearch;
import com.companyguard.repo.SavedSearchRepository;
import com.companyguard.search.SearchService;
import com.companyguard.search.Spl;
import com.companyguard.service.ApiException;
import com.companyguard.service.AuditService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;

/** Splunk-style search. Raw logs can hold personal data, so only security staff (Admin, Analyst) may search. */
@RestController
@RequestMapping("/api/search")
@PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
public class SearchController {
    private final SearchService search;
    private final SavedSearchRepository saved;
    private final AuditService audit;

    public SearchController(SearchService search, SavedSearchRepository saved, AuditService audit) {
        this.search = search;
        this.saved = saved;
        this.audit = audit;
    }

    static final String TIME_RE = "^$|^(now|0|[+-]?\\d+[a-z]*(@[a-z]+)?|@[a-z]+|\\d{4}-\\d{2}-\\d{2}T[0-9:.]+Z)$";

    public record SearchRequest(@NotBlank @Size(max = Spl.MAX_QUERY_LENGTH) String query,
                                @Size(max = 40) @Pattern(regexp = TIME_RE, message = "bad time") String earliest,
                                @Size(max = 40) @Pattern(regexp = TIME_RE, message = "bad time") String latest,
                                Integer offset, Integer limit) {}

    public record SavedSearchRequest(@NotBlank @Size(max = 100) String name,
                                     @NotBlank @Size(max = Spl.MAX_QUERY_LENGTH) String query,
                                     @Size(max = 40) @Pattern(regexp = TIME_RE, message = "bad time") String earliest,
                                     @Size(max = 40) @Pattern(regexp = TIME_RE, message = "bad time") String latest,
                                     boolean shared, @Size(max = 300) String description) {}

    public record SavedSearchDto(Long id, String name, String query, String earliest, String latest, String owner,
                                 boolean shared, String description, Instant createdAt, Instant updatedAt, boolean mine) {
        static SavedSearchDto of(SavedSearch s, String me) {
            return new SavedSearchDto(s.getId(), s.getName(), s.getQuery(), s.getEarliest(), s.getLatest(), s.getOwner(),
                    s.isShared(), s.getDescription(), s.getCreatedAt(), s.getUpdatedAt(), s.getOwner().equals(me));
        }
    }

    @PostMapping
    public SearchService.Response run(Authentication a, @Valid @RequestBody SearchRequest req) {
        return search.search(a.getName(), new SearchService.Request(req.query(), req.earliest(), req.latest(),
                req.offset() == null ? 0 : req.offset(), req.limit() == null ? 50 : req.limit()));
    }

    @GetMapping("/saved")
    public List<SavedSearchDto> list(Authentication a) {
        return saved.visibleTo(a.getName()).stream().map(s -> SavedSearchDto.of(s, a.getName())).toList();
    }

    /** Saves a search. Saving again under the same name updates your own copy. */
    @PostMapping("/saved")
    @Transactional
    public SavedSearchDto save(Authentication a, @Valid @RequestBody SavedSearchRequest req) {
        Spl.parse(req.query()); // refuse searches that would not run
        String name = req.name().trim();
        SavedSearch s = saved.findByOwnerAndName(a.getName(), name).orElse(null);
        if (s == null) {
            s = new SavedSearch(name, req.query(), req.earliest(), req.latest(), a.getName(), req.shared(), req.description());
        } else {
            s.setQuery(req.query());
            s.setEarliest(req.earliest());
            s.setLatest(req.latest());
            s.setShared(req.shared());
            s.setDescription(req.description());
            s.setUpdatedAt(Instant.now());
        }
        s = saved.save(s);
        audit.record(a.getName(), "SAVED_SEARCH_SAVE", name + (req.shared() ? " (shared)" : "") + ": " + req.query(), true);
        return SavedSearchDto.of(s, a.getName());
    }

    @DeleteMapping("/saved/{id}")
    @Transactional
    public void delete(Authentication a, @PathVariable Long id) {
        SavedSearch s = saved.findById(id).orElseThrow(() -> ApiException.notFound("Saved search"));
        boolean admin = a.getAuthorities().stream().anyMatch(g -> g.getAuthority().equals("ROLE_" + Role.ADMIN.name()));
        if (!s.getOwner().equals(a.getName()) && !admin) {
            if (!s.isShared()) throw ApiException.notFound("Saved search");
            throw new ApiException(HttpStatus.FORBIDDEN, "Only the owner or an admin can delete this saved search");
        }
        saved.delete(s);
        audit.record(a.getName(), "SAVED_SEARCH_DELETE", s.getName() + " (owner " + s.getOwner() + ")", true);
    }
}
