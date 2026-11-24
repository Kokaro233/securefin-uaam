\set ON_ERROR_STOP on
\getenv migration_password MIGRATION_PASSWORD
\getenv runtime_password RUNTIME_PASSWORD

BEGIN;
CREATE ROLE securefin_migration LOGIN PASSWORD :'migration_password';
CREATE ROLE securefin_runtime LOGIN PASSWORD :'runtime_password';
CREATE ROLE securefin_maintenance LOGIN;
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"DBNAME" TO securefin_migration, securefin_runtime, securefin_maintenance;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CREATE ON DATABASE :"DBNAME" TO securefin_migration;
GRANT USAGE, CREATE ON SCHEMA public TO securefin_migration;
GRANT USAGE ON SCHEMA public TO securefin_runtime, securefin_maintenance;
COMMIT;
