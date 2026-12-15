package com.github.irybov.bankdemomvc.dao;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;

import javax.persistence.EntityManager;
import javax.persistence.PersistenceContext;
import javax.persistence.TypedQuery;
import javax.persistence.criteria.CriteriaBuilder;
import javax.persistence.criteria.CriteriaQuery;
import javax.persistence.criteria.Predicate;
import javax.persistence.criteria.Root;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.support.PageableExecutionUtils;
import org.springframework.stereotype.Repository;

import com.github.irybov.bankdemomvc.entity.Operation;
import com.github.irybov.bankdemomvc.entity.Operation_;

@Repository
public class OperationDAO {
	
	@PersistenceContext
	private EntityManager entityManager;
	
	public void save(Operation operation) {
		entityManager.persist(operation);
	}
	
	public Operation getById(long id) {
		return entityManager.find(Operation.class, id);
	}
	
	public List<Operation> getAll(int id) {
		return entityManager.createQuery
				("SELECT o FROM Operation o WHERE o.sender=:id OR o.recipient=:id ORDER BY id DESC",
				Operation.class)
				.setParameter("id", id)					
				.getResultList();
	}
	
/*	public Page<Operation> getPage(int id, Pageable pageable){
		
		long count = (long) entityManager.createQuery("SELECT COUNT(o.id) FROM Operation o "
				+ "WHERE o.sender=:id OR o.recipient=:id")
				.setParameter("id", id)
				.getSingleResult();
		
		List<Operation> operations = entityManager.createQuery
				("SELECT o FROM Operation o WHERE o.sender=:id OR o.recipient=:id ORDER BY id DESC",
				Operation.class)
				.setParameter("id", id)
				.setFirstResult(pageable.getPageNumber() * pageable.getPageSize())
				.setMaxResults(pageable.getPageSize())
				.getResultList();
		
		return new PageImpl<>(operations, pageable, count);
	}*/
	
	public Page<Operation> getPage(int id, String action, double minval, double maxval, 
			OffsetDateTime mindate, OffsetDateTime maxdate, Pageable pageable) {
		
	    CriteriaBuilder builder = entityManager.getCriteriaBuilder();

	    CriteriaQuery<Operation> query = builder.createQuery(Operation.class);
	    Root<Operation> root = query.from(Operation.class);
	    query.select(root);
	    query.where(buildPredicates(builder, root, id, action, minval, maxval, mindate, maxdate));
	    query.orderBy(builder.desc(root.get(Operation_.ID)));

	    List<Operation> operations = entityManager.createQuery(query)
	            .setFirstResult((int) pageable.getOffset())
	            .setMaxResults(pageable.getPageSize())
	            .getResultList();

	    return PageableExecutionUtils.getPage(operations, pageable, () -> {
	        CriteriaQuery<Long> countQuery = builder.createQuery(Long.class);
	        Root<Operation> countRoot = countQuery.from(Operation.class);
	        countQuery.select(builder.count(countRoot));
	        countQuery.where(buildPredicates(builder, countRoot, id, action, minval, maxval, mindate, maxdate));
	        return entityManager.createQuery(countQuery).getSingleResult();
	    });
	}
	private Predicate[] buildPredicates(CriteriaBuilder builder, Root<Operation> root,
	        int id, String action, Double minval, Double maxval,
	        OffsetDateTime mindate, OffsetDateTime maxdate) {

	    List<Predicate> predicates = new ArrayList<>();

	    predicates.add(builder.or(
	            builder.equal(root.get(Operation_.SENDER), id),
	            builder.equal(root.get(Operation_.RECIPIENT), id)
	    ));

	    if (action != null && !action.trim().isEmpty()) {
	        predicates.add(builder.like(
	                builder.lower(root.get(Operation_.ACTION)),
	                "%" + action.trim().toLowerCase() + "%"
	        ));
	    }

	    if (minval != null && maxval != null) {
	        predicates.add(builder.between(root.get(Operation_.AMOUNT), minval, maxval));
	    }
	    else if (minval != null) {
	        predicates.add(builder.greaterThanOrEqualTo(root.get(Operation_.AMOUNT), minval));
	    }
	    else if (maxval != null) {
	        predicates.add(builder.lessThanOrEqualTo(root.get(Operation_.AMOUNT), maxval));
	    }

	    if (mindate != null && maxdate != null) {
	        predicates.add(builder.between(root.get(Operation_.CREATED_AT), mindate, maxdate));
	    }
	    else if (mindate != null) {
	        predicates.add(builder.greaterThanOrEqualTo(root.get(Operation_.CREATED_AT), mindate));
	    }
	    else if (maxdate != null) {
	        predicates.add(builder.lessThanOrEqualTo(root.get(Operation_.CREATED_AT), maxdate));
	    }

	    return predicates.toArray(new Predicate[0]);
	}
	
}
