-- First get a duckdb terminal with:
-- duckdb warehouse.duckdb


SHOW TABLES;

--List columns
DESCRIBE [table_name];

-- Count rows in a table
SELECT COUNT(*) FROM [table_name];

-- View all tables with their record count at once
SELECT '[First_table_name]' AS table_name, COUNT(*) AS record_count FROM [table_name]
UNION ALL
SELECT '[Second_table_name]', COUNT(*) FROM [table_name]
UNION ALL
SELECT '[Third_table_name]', COUNT(*) FROM [table_name];

-- View database size info
PRAGMA database_size;

-- List all schemas
SELECT * FROM information_schema.schemata;

-- Test the info in a table - do for different tables
SELECT '=== [table_name] Sample ===' AS info;
SELECT * FROM [table_name]
LIMIT 10;


