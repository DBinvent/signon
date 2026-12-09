// Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
use super::*;
use crate::labac::{Entry, Label, Resource};
use uuid::Uuid;

fn subject(groups: &[&str], ceiling: Option<i16>) -> Subject {
    Subject { user_id: Uuid::new_v4(), groups: groups.iter().map(|g| g.to_string()).collect(), ceiling, version: 1,
        ..Default::default() }
}

fn entry(id: i64, kind: &str, resource: &str, group: &str, level: i16, shared: bool) -> Entry {
    Entry { id, kind: kind.into(), resource: resource.into(), group: group.into(), level, shared, ..Default::default() }
}

const DOCS: &str = "postgres.public.docs";

/// staff: update on docs.note alone; readers: select on the table; ops: update on the schema, shared down;
/// docs.sal private - hr's own
fn acl() -> Acl {
    let mut a = Acl::default();
    a.add_entry(entry(1, COLUMN, "postgres.public.docs.note", "staff", 3, false));
    a.add_entry(entry(2, TABLE, DOCS, "readers", 1, false));
    a.add_entry(entry(3, SCHEMA, "postgres.hr", "ops", 3, true));
    a.add_resource(Resource { kind: COLUMN.into(), id: "postgres.public.docs.sal".into(), private: true, ..Default::default() });
    a.add_entry(entry(4, COLUMN, "postgres.public.docs.sal", "hr", 1, false));
    a
}

#[test]
fn the_tree_s_parents_come_from_the_ids() {
    assert_eq!(parent_of(COLUMN, "db.s.t.c"), Some((TABLE.into(), "db.s.t".into())));
    assert_eq!(parent_of(TABLE, "db.s.t"), Some((SCHEMA.into(), "db.s".into())));
    assert_eq!(parent_of(SCHEMA, "db.s"), Some((DATABASE.into(), "db".into())));
    assert_eq!(parent_of(DATABASE, "db"), None);
    assert_eq!(parent_of("department", "a.b"), None, "another kind has no parent by its id");
    assert_eq!(parent_of(COLUMN, "*"), None);
    assert_eq!(table_id("postgres", "public", "docs"), DOCS);
}

/// [labac-columns] a table is governed once its tree has an entry; one with none keeps the node's grants
#[test]
fn a_table_is_governed_by_an_entry_in_its_tree() {
    let a = acl();
    assert!(a.governs(DOCS), "entries on the table and its columns");
    assert!(a.governs("postgres.hr.pay"), "a shared entry on its schema");
    assert!(!a.governs("postgres.public.other"), "nothing in its tree");
    let mut b = Acl::default();
    b.add_entry(entry(1, SCHEMA, "postgres.public", "ops", 3, false));
    assert!(!b.governs(DOCS), "an entry on the schema not shared down governs none of its tables");
    b.add_entry(entry(2, DATABASE, "postgres", "ops", 1, true));
    assert!(b.governs(DOCS), "a shared one on the database does");
    let mut c = Acl::default();
    c.add_entry(entry(1, COLUMN, ANY, "staff", 1, false));
    assert!(c.governs("x.y.z"), "an entry on every column governs every table");
}

/// [labac-columns] ABAC inheritance: a write on one column gives the read of the whole row, and nothing more
#[test]
fn a_column_write_gives_the_read_of_its_table() {
    let a = acl();
    let staff = subject(&["staff"], None);
    let t = a.table_level(&staff, DOCS);
    assert_eq!((t.level, t.entry), (1, Some(1)), "read by the column's entry: {t:?}");
    assert!(a.column_allowed(&staff, DOCS, "note", "update"));
    assert!(a.column_allowed(&staff, DOCS, "title", "select"), "whole rows: the other columns read");
    assert!(!a.column_allowed(&staff, DOCS, "title", "update"), "not written");
    assert!(!a.column_allowed(&staff, DOCS, "title", "insert"));
    assert!(!a.column_allowed(&staff, DOCS, "sal", "select"), "a private column: its own entries only");
    assert!(!a.allowed(&staff, TABLE, DOCS, "delete"), "a column gives no table action but the read");
    let nobody = subject(&["guests"], None);
    assert_eq!(a.table_level(&nobody, DOCS).level, 0);
    assert!(!a.column_allowed(&nobody, DOCS, "note", "select"));
}

/// [labac-columns] a private table takes no read from a column: only its own entries
#[test]
fn a_private_table_takes_no_read_from_a_column() {
    let mut a = acl();
    a.add_resource(Resource { kind: TABLE.into(), id: DOCS.into(), private: true, ..Default::default() });
    let staff = subject(&["staff"], None);
    assert_eq!(a.table_level(&staff, DOCS).level, 0);
    assert!(!a.column_allowed(&staff, DOCS, "title", "select"));
    assert!(a.column_allowed(&staff, DOCS, "note", "update"), "the column's own entry still holds");
}

/// [labac-columns] the table's level covers its columns, unshared; a schema's reaches them when shared;
/// a private column is hidden from the table's readers but not from its own group
#[test]
fn a_column_takes_the_table_s_level_and_its_own() {
    let a = acl();
    let reader = subject(&["readers"], None);
    assert!(a.column_allowed(&reader, DOCS, "title", "select"));
    assert!(!a.column_allowed(&reader, DOCS, "note", "update"));
    assert!(!a.column_allowed(&reader, DOCS, "sal", "select"), "private: hidden");
    let hr = subject(&["hr"], None);
    assert!(a.column_allowed(&hr, DOCS, "sal", "select"));
    assert!(a.column_allowed(&hr, DOCS, "title", "select"), "its column gives the row");
    let ops = subject(&["ops"], None);
    assert!(a.column_allowed(&ops, "postgres.hr.pay", "amount", "update"), "the schema's, shared down");
    assert!(!a.column_allowed(&ops, DOCS, "title", "select"), "another schema");
}

/// [labac-columns] the ceiling caps a column's level and the read it gives; a label condition counts as on
/// any entry
#[test]
fn the_ceiling_and_a_label_hold_on_columns() {
    let a = acl();
    let capped = subject(&["staff"], Some(0));
    assert_eq!(a.table_level(&capped, DOCS).level, 0);
    assert!(!a.column_allowed(&capped, DOCS, "note", "update"));
    let two = subject(&["staff"], Some(2));
    assert!(!a.column_allowed(&two, DOCS, "note", "update"), "update needs 3");
    assert!(a.column_allowed(&two, DOCS, "note", "select"));

    let mut b = Acl::default();
    b.add_entry(Entry { label: Some("department=sales".into()), ..entry(1, COLUMN, "postgres.public.docs.note", "*", 3, false) });
    let mut sales = subject(&["any"], None);
    sales.labels.insert(Label { key: "department".into(), value: "sales".into(), level: 0 });
    assert!(b.column_allowed(&sales, DOCS, "note", "update"));
    assert!(b.column_allowed(&sales, DOCS, "id", "select"));
    assert!(!b.column_allowed(&subject(&["any"], None), DOCS, "note", "select"), "not of sales");
}

/// [labac-columns] an entry on every column: each table's columns, and the read of each table
#[test]
fn an_entry_on_every_column_reaches_every_table() {
    let mut a = Acl::default();
    a.add_entry(entry(1, COLUMN, ANY, "auditors", 1, false));
    let s = subject(&["auditors"], None);
    assert_eq!(a.table_level(&s, "x.y.z").level, 1);
    assert!(a.column_allowed(&s, "x.y.z", "c", "select"));
    assert!(!a.column_allowed(&s, "x.y.z", "c", "update"));
}

/// [labac-columns] a resource row for a column of the tree without a parent still finds its table by its id
#[test]
fn a_listed_column_without_a_parent_finds_its_table() {
    let mut a = Acl::default();
    a.add_resource(Resource { kind: COLUMN.into(), id: "postgres.public.docs.title".into(), ..Default::default() });
    a.add_entry(entry(1, TABLE, DOCS, "ops", 3, true));
    let ops = subject(&["ops"], None);
    let w = a.level(&ops, COLUMN, "postgres.public.docs.title");
    assert_eq!((w.level, w.on), (3, Some((TABLE.to_string(), DOCS.to_string()))));
}

/// [labac-columns] review 2026-12-09: a private table's columns take none of its schema's shared entries; an
/// entry on every column does not reach a private column; a table named with a dot is no other table's column
#[test]
fn private_tables_and_columns_take_nothing_shared_or_from_every_column() {
    let mut a = Acl::default();
    a.add_entry(entry(1, SCHEMA, "postgres.public", "ops", 3, true));
    a.add_resource(Resource { kind: TABLE.into(), id: DOCS.into(), private: true, ..Default::default() });
    a.add_entry(entry(2, TABLE, DOCS, "owners", 3, false));
    let ops = subject(&["ops"], None);
    assert_eq!(a.table_level(&ops, DOCS).level, 0);
    assert!(!a.column_allowed(&ops, DOCS, "note", "select"), "the schema's shared entry stops at the private table");
    assert!(!a.column_allowed(&ops, DOCS, "note", "update"));
    assert!(a.column_allowed(&ops, "postgres.public.files", "name", "update"), "a table not private: shared down");
    assert!(a.column_allowed(&subject(&["owners"], None), DOCS, "note", "update"), "the private table's own entry");

    let mut b = Acl::default();
    b.add_entry(entry(1, COLUMN, ANY, "auditors", 1, false));
    b.add_resource(Resource { kind: COLUMN.into(), id: "postgres.public.docs.sal".into(), private: true, ..Default::default() });
    let auditors = subject(&["auditors"], None);
    assert!(b.column_allowed(&auditors, DOCS, "note", "select"), "every column");
    assert!(!b.column_allowed(&auditors, DOCS, "sal", "select"), "but not a private one");

    let mut c = Acl::default();
    c.add_entry(entry(1, COLUMN, "postgres.public.docs.x.col", "staff", 3, false));
    let staff = subject(&["staff"], None);
    assert!(!c.governs(DOCS), "docs.x's column is not docs'");
    assert_eq!(c.table_level(&staff, DOCS).level, 0);
    assert!(c.governs("postgres.public.docs.x"));
}
