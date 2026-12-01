-- The databases of the two id-mode servers, auth-serial and auth-uuid (see harness/README.md).
-- The Postgres image runs this once, on an empty data directory, so an existing volume needs
-- `down -v` before they appear. The healthcheck in docker-compose.yml asks over TCP, which answers
-- only after this file has run.
CREATE DATABASE harness_serial;
CREATE DATABASE harness_uuid;
