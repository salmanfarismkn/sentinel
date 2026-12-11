CREATE TABLE backup_test_records (
    record_key text PRIMARY KEY,
    record_value text NOT NULL
);

INSERT INTO backup_test_records (record_key, record_value)
VALUES ('fixture-001', 'sentinel-disposable-backup-test');
