"""Independent read-only checks of financial references and exact totals.

SQL is shared by live storage audit and backup restores on PostgreSQL.
No customer amounts or object names are printed by this module.
"""
import hashlib
import json

REFERENCES_SQL = """
SELECT json_build_object('key', object_key, 'sha256', file_sha256)::text FROM import_batches
UNION ALL SELECT json_build_object('key', object_key, 'sha256', file_sha256)::text FROM import_rejections
"""
CHECKS = {
    "batch_totals": """SELECT count(*) FROM import_batches b LEFT JOIN
        (SELECT batch_id,count(*) n,coalesce(sum(amount_minor),0) total FROM records GROUP BY batch_id) r
        ON r.batch_id=b.id WHERE b.row_count <> coalesce(r.n,0) OR b.total_minor <> coalesce(r.total,0)""",
    "record_scope": """SELECT count(*) FROM records r JOIN import_batches b ON b.id=r.batch_id
        WHERE (r.period_id,r.source_id,r.kind) IS DISTINCT FROM (b.period_id,b.source_id,b.kind)""",
    "profile_scope": """SELECT (SELECT count(*) FROM import_batches b JOIN import_profiles p ON p.id=b.profile_id
        WHERE p.source_id<>b.source_id) + (SELECT count(*) FROM import_rejections b JOIN import_profiles p
        ON p.id=b.profile_id WHERE p.source_id<>b.source_id)""",
    "object_address": """SELECT (SELECT count(*) FROM import_batches WHERE
        object_key <> 'originals/' || source_id::text || '/' || file_sha256)
        + (SELECT count(*) FROM import_rejections WHERE
        object_key <> 'rejected/' || source_id::text || '/' || file_sha256)""",
    "match_scope": """SELECT count(*) FROM match_members m JOIN match_groups g ON g.id=m.group_id
        JOIN records r ON r.id=m.record_id WHERE (g.period_id,g.source_id) IS DISTINCT FROM
        (r.period_id,r.source_id) OR m.active IS DISTINCT FROM (g.state='approved')""",
    "match_rule": """SELECT count(*) FROM match_groups g JOIN match_rules r ON r.id=g.rule_id
        WHERE (g.source_id,g.rule_version) IS DISTINCT FROM (r.source_id,r.version)""",
    "match_totals": """SELECT count(*) FROM match_groups g LEFT JOIN
        (SELECT m.group_id, count(*) FILTER (WHERE r.kind='external') ext_count,
         count(*) FILTER (WHERE r.kind='internal') int_count,
         coalesce(sum(r.amount_minor) FILTER (WHERE r.kind='external'),0) ext,
         coalesce(sum(r.amount_minor) FILTER (WHERE r.kind='internal'),0) intl
         FROM match_members m JOIN records r ON r.id=m.record_id GROUP BY m.group_id) x ON x.group_id=g.id
        WHERE coalesce(x.ext_count,0)=0 OR coalesce(x.int_count,0)=0 OR
        (g.external_minor,g.internal_minor,g.delta_minor) IS DISTINCT FROM (x.ext,x.intl,x.ext-x.intl)""",
    "duplicate_active": """SELECT count(*) FROM (SELECT record_id FROM match_members WHERE active
        GROUP BY record_id HAVING count(*)>1) x""",
    "closed_snapshot_link": """SELECT count(*) FROM periods p WHERE p.status='closed' AND NOT EXISTS
        (SELECT 1 FROM period_snapshots s WHERE s.period_id=p.id AND s.sequence=p.version
         AND s.sha256=p.snapshot_sha256 AND s.content::jsonb=p.snapshot::jsonb)""",
}
SNAPSHOTS_SQL = """
SELECT json_build_object('content',content,'sha256',sha256)::text FROM period_snapshots
UNION ALL SELECT json_build_object('content',snapshot,'sha256',snapshot_sha256)::text
FROM periods WHERE status='closed'
"""


def references(query):
    result = {}
    for row in query(REFERENCES_SQL).splitlines():
        item = json.loads(row)
        key, digest = item["key"], item["sha256"]
        if key in result and result[key] != digest:
            raise RuntimeError("Conflicting digests for one original")
        result[key] = digest
    return result


def financial_checks(query):
    result = {name: int(query(sql).strip()) for name, sql in CHECKS.items()}
    snapshots = [json.loads(row) for row in query(SNAPSHOTS_SQL).splitlines()]
    result["snapshot_checksum"] = sum(
        hashlib.sha256(json.dumps(item["content"], sort_keys=True, separators=(",", ":"))
                       .encode("utf-8")).hexdigest() != item["sha256"]
        for item in snapshots)
    return result
