-- The database of the serial-id server, auth-mysql-serial. The MySQL image runs this once, on an
-- empty data directory, after it has created the `harness` database and user, so an existing
-- volume needs `down -v` before it appears.
CREATE DATABASE harness_serial;
GRANT ALL ON harness_serial.* TO 'harness'@'%';
