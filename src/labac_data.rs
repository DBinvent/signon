// Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
//! [labac-columns] The database's own tree as labac resources: a database, its schemas, their tables and a
//! table's columns - kinds [`DATABASE`], [`SCHEMA`], [`TABLE`], [`COLUMN`], each id the dotted path as
//! PostgreSQL holds the names (`postgres`, `postgres.public`, `postgres.public.docs`,
//! `postgres.public.docs.note`), its parent the path one step shorter unless `labac_resources` names another.
//! An entry on them gives a group, or one person, a level on the action scale (select 1, insert 2, update 3,
//! soft_delete 4, delete 5, ddl 6), with a label condition as any entry. A name with a dot in it is not
//! one of them.
//!
//! - **Off until configured:** a table none of whose tree has an entry - on itself, on a column of it, on every
//!   table or column (`*`), or a shared one on its schema or database - is not governed ([`Acl::governs`]): its
//!   columns are left to the node's grants, as before.
//! - **A table's level** covers each of its columns - a column is a part of the table, not a child that needs
//!   `shared`; a schema's or a database's reaches its tables when `shared`, as for any resource.
//! - **A column's level** ([`Acl::column_level`]): its own entries (those on every column too), over the
//!   table's ([`Acl::table_level`]) - a private column takes only the entries that name it, so one is hidden
//!   from whoever has none; a column of a private table takes the table's own entries, none shared down to it.
//! - **Inheritance up** ([`Acl::table_level`]): a level on a column gives the read (select) of its table -
//!   whole rows, as labac's row predicates filter any read: the person reaches the row to write the column.
//!   A private table takes no such read, only its own entries. A schema or a database asks no level here.
//! - A name with a dot in it is no name of the tree: its ids would read as another table's.
//! - **Connect:** a database is open to every subject; no level is asked for it here.
//! - signon's own levels: an OPA is not asked for these kinds.

use super::{Acl, Subject, Why, ANY};

/// a database
pub const DATABASE: &str = "pg.database";
/// a schema of a database: `<db>.<schema>`
pub const SCHEMA: &str = "pg.schema";
/// a table: `<db>.<schema>.<table>`
pub const TABLE: &str = "pg.table";
/// a column of a table: `<db>.<schema>.<table>.<column>`
pub const COLUMN: &str = "pg.column";

/// a table's id: `<db>.<schema>.<table>`
pub fn table_id(db: &str, schema: &str, table: &str) -> String {
    format!("{db}.{schema}.{table}")
}

/// the parent of a resource of the database's tree by its id: a column's table, a table's schema, a schema's
/// database; `None` for a database or another kind
pub fn parent_of(kind: &str, id: &str) -> Option<(String, String)> {
    let up = match kind {
        COLUMN => TABLE,
        TABLE => SCHEMA,
        SCHEMA => DATABASE,
        _ => return None,
    };
    if id == ANY {
        return None;
    }
    id.rsplit_once('.').map(|(p, _)| (up.to_string(), p.to_string()))
}

/// whether `id` is a column of table `table`: the table's id, a dot, a name with no dot
fn column_of(id: &str, table: &str) -> bool {
    id.strip_prefix(table).and_then(|r| r.strip_prefix('.')).is_some_and(|c| !c.is_empty() && !c.contains('.'))
}

impl Acl {
    fn has_entries(&self, kind: &str, id: &str) -> bool {
        self.entries.get(&(kind.to_string(), id.to_string())).is_some_and(|v| !v.is_empty())
    }

    fn is_private(&self, kind: &str, id: &str) -> bool {
        self.resources.get(&(kind.to_string(), id.to_string())).is_some_and(|r| r.private)
    }

    /// [labac-columns] whether labac governs the columns of table `table` (its id, [`table_id`]): an entry on
    /// the table, on a column of it, on every table or column, or a shared one on its schema or database
    pub fn governs(&self, table: &str) -> bool {
        if self.has_entries(TABLE, table) || self.has_entries(TABLE, ANY) || self.has_entries(COLUMN, ANY) {
            return true;
        }
        if self.entries.iter().any(|((k, id), v)| k == COLUMN && column_of(id, table) && !v.is_empty()) {
            return true;
        }
        let mut at = self.resources.get(&(TABLE.to_string(), table.to_string())).and_then(|r| r.parent.clone())
            .or_else(|| parent_of(TABLE, table));
        for _ in 0..super::MAX_DEPTH {
            let Some(k) = at else { break };
            if self.entries.get(&k).is_some_and(|v| v.iter().any(|e| e.shared))
                || self.entries.get(&(k.0.clone(), ANY.to_string())).is_some_and(|v| v.iter().any(|e| e.shared)) {
                return true;
            }
            at = self.resources.get(&k).and_then(|r| r.parent.clone()).or_else(|| parent_of(&k.0, &k.1));
        }
        false
    }

    /// [labac-columns] `s`'s level on table `table`: its own entries and those shared down ([`Acl::level`]) -
    /// raised to select by a level on any of its columns, unless the table is private: to write a column the
    /// person reads its rows. The ceiling caps it.
    pub fn table_level(&self, s: &Subject, table: &str) -> Why {
        let own = self.level(s, TABLE, table);
        let read = self.action_level(TABLE, "select").unwrap_or(1);
        if own.level >= read || self.is_private(TABLE, table) {
            return own;
        }
        // its columns that have entries, and - for the entries on every column - any one of them
        let mut ids: Vec<String> = self.entries.keys().filter(|(k, id)| k == COLUMN && column_of(id, table))
            .map(|(_, id)| id.clone()).collect();
        if self.has_entries(COLUMN, ANY) {
            ids.push(format!("{table}.{ANY}"));
        }
        let by_column = ids.iter().map(|id| self.own_column_level(s, id, true)).filter(|w| w.level > 0).max_by_key(|w| w.level);
        match by_column {
            Some(w) => {
                let level = match s.ceiling {
                    Some(c) if c < read => c.max(0),
                    _ => read,
                };
                Why { level, entry: w.entry, on: w.on, label: w.label, capped: level < read }
            }
            None => own,
        }
    }

    /// a column's level from its own entries alone - with `every`, those on every column too - the ceiling
    /// over it
    fn own_column_level(&self, s: &Subject, column: &str, every: bool) -> Why {
        let mut best = Why::default();
        let mut keys = vec![(COLUMN.to_string(), column.to_string())];
        if every {
            keys.push((COLUMN.to_string(), ANY.to_string()));
        }
        for k in keys {
            for e in self.entries.get(&k).map(Vec::as_slice).unwrap_or(&[]) {
                if let Some((lv, label)) = Self::entry_level(e, s, self.resources.get(&(COLUMN.to_string(), column.to_string()))) {
                    if lv > best.level {
                        best = Why { level: lv, entry: Some(e.id), on: Some(k.clone()), label, capped: false };
                    }
                }
            }
        }
        if let Some(c) = s.ceiling {
            if best.level > c {
                best.level = c.max(0);
                best.capped = true;
            }
        }
        best
    }

    /// [labac-columns] `s`'s level on column `column` of table `table`: its own entries and those on every
    /// column, over its table's level ([`Acl::table_level`]: the table's own and shared-down entries - its own
    /// alone when private - and the read a column gives); a private column: the entries that name it alone
    pub fn column_level(&self, s: &Subject, table: &str, column: &str) -> Why {
        let id = format!("{table}.{column}");
        if self.is_private(COLUMN, &id) {
            return self.own_column_level(s, &id, false);
        }
        let own = self.own_column_level(s, &id, true);
        let t = self.table_level(s, table);
        if t.level > own.level { t } else { own }
    }

    /// [labac-columns] whether `s` may `action` (select, insert, update) column `column` of table `table` - of a
    /// governed table ([`Acl::governs`]): one that is not has no entry, nothing is allowed here, the node's
    /// grants decide
    pub fn column_allowed(&self, s: &Subject, table: &str, column: &str, action: &str) -> bool {
        let Some(need) = self.action_level(COLUMN, action) else { return false };
        let got = self.column_level(s, table, column).level;
        got > 0 && got >= need
    }
}

#[cfg(test)]
#[path = "labac_data_test.rs"]
mod tests;
