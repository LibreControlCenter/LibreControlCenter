pragma user_version = 0;
BEGIN TRANSACTION;
CREATE TABLE record (id integer primary key, at int, user text, address text, site text, what text, args text, status int);
CREATE TABLE sessions (hash text primary key, user text, kind text, id text, label text, made int, used int, until int) without rowid;
CREATE TABLE users (name text primary key, password text, rights text, made int) without rowid;
INSERT INTO "users" VALUES('anna','1746e046e4dfd5f3854132e35094a703:2a40727d3840698df6a4fde9f6ca69bdaa420d808a5e2db3197eb721575c5dd883c294e4c80a65abdf79f6280f93f37bbf8e9efd5afdc91ab4f274e98edc3615','{"*": "everything"}',1798041462);
CREATE INDEX record_site on record (site, id);
COMMIT;
