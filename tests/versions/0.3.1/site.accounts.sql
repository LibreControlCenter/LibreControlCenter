pragma user_version = 0;
BEGIN TRANSACTION;
CREATE TABLE record (id integer primary key, at int, user text, address text, site text, what text, args text, status int);
CREATE TABLE sessions (hash text primary key, user text, kind text, id text, label text, made int, used int, until int) without rowid;
CREATE TABLE users (name text primary key, password text, rights text, made int) without rowid;
INSERT INTO "users" VALUES('anna','c79f20967576e53931c042b587153c87:a00aac66abca16b46349efe25c27eadf8b57f0ce7a835910f9ac1c4c6ed8bef17de8a528b9abc7eaa37dfdf3734e8669188c74ba605b5a5e333af7355595b46a','{"*": "everything"}',1798041463);
CREATE INDEX record_site on record (site, id);
COMMIT;
