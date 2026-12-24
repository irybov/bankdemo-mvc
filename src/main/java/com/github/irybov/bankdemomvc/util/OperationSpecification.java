package com.github.irybov.bankdemomvc.util;

import java.time.OffsetDateTime;

import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Component;

import com.github.irybov.bankdemomvc.entity.Operation;
import com.github.irybov.bankdemomvc.entity.Operation_;

@Component
public class OperationSpecification {

	public static Specification<Operation> hasAction(String action) {
		return (root, query, builder) -> {
			if (action == null || action.isBlank()) {
				return null;
			}
			return builder.like(root.get(Operation_.ACTION), "%" + action + "%");
		};
	}

	public static Specification<Operation> hasOwner(Integer id) {
		return (root, query, builder) -> {
			if (id == null || id < 0) {
				return null;
			}
			return builder.or(
					builder.equal(root.get(Operation_.SENDER), id),
					builder.equal(root.get(Operation_.RECIPIENT), id)
			);
		};
	}

	public static Specification<Operation> amountBetween(Double minval, Double maxval) {
		return (root, query, builder) -> {
			if (minval != null && maxval != null) {
				return builder.between(root.get(Operation_.AMOUNT), minval, maxval);
			}
			if (minval != null) {
				return builder.greaterThanOrEqualTo(root.get(Operation_.AMOUNT), minval);
			}
			if (maxval != null) {
				return builder.lessThanOrEqualTo(root.get(Operation_.AMOUNT), maxval);
			}
			return null;
		};
	}

	public static Specification<Operation> dateBetween(OffsetDateTime mindate, OffsetDateTime maxdate) {
		return (root, query, builder) -> {
			if (mindate != null && maxdate != null) {
				return builder.between(root.get(Operation_.CREATED_AT), mindate, maxdate);
			}
			if (mindate != null) {
				return builder.greaterThanOrEqualTo(root.get(Operation_.CREATED_AT), mindate);
			}
			if (maxdate != null) {
				return builder.lessThanOrEqualTo(root.get(Operation_.CREATED_AT), maxdate);
			}
			return null;
		};
	}

	public static Specification<Operation> orderBy(Specification<Operation> spec) {
		return (root, query, builder) -> {
			query.orderBy(builder.desc(root.get(Operation_.ID)));
			return spec == null ? null : spec.toPredicate(root, query, builder);
		};
	}
}
