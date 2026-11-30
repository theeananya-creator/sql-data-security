-- =====================================================
-- Week 3: Data Security and Access Control (MySQL 8.0)
-- Run as root. Safe to re-run.
-- =====================================================

-- Clean up from earlier runs
DROP DATABASE IF EXISTS shop_db;
DROP USER IF EXISTS 'alice_admin'@'localhost', 'bob_sales'@'localhost',
                    'carol_analyst'@'localhost', 'dave_auditor'@'localhost';
DROP ROLE IF EXISTS 'db_admin', 'sales_rep', 'analyst', 'auditor';

-- ---------- Step 1: Schema ----------
CREATE DATABASE shop_db;
USE shop_db;

CREATE TABLE customers (
    customer_id   INT AUTO_INCREMENT PRIMARY KEY,
    full_name     VARCHAR(100) NOT NULL,
    email         VARCHAR(100) NOT NULL UNIQUE,
    phone         VARCHAR(20),
    card_number   VARBINARY(255),
    sales_rep     VARCHAR(50) NOT NULL,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE orders (
    order_id     INT AUTO_INCREMENT PRIMARY KEY,
    customer_id  INT NOT NULL,
    amount       DECIMAL(10,2) NOT NULL,
    order_date   DATE NOT NULL,
    FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
);

CREATE TABLE app_users (
    user_id        INT AUTO_INCREMENT PRIMARY KEY,
    username       VARCHAR(50) UNIQUE NOT NULL,
    salt           VARBINARY(16) NOT NULL,
    password_hash  CHAR(64) NOT NULL
);

CREATE TABLE audit_log (
    audit_id    INT AUTO_INCREMENT PRIMARY KEY,
    db_user     VARCHAR(100),
    action      VARCHAR(20),
    table_name  VARCHAR(50),
    record_id   INT,
    old_value   TEXT,
    new_value   TEXT,
    changed_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ---------- Step 2: Roles and users ----------
CREATE ROLE 'db_admin', 'sales_rep', 'analyst', 'auditor';

CREATE USER 'alice_admin'@'localhost'
    IDENTIFIED BY 'Adm!n#Str0ng2026'
    REQUIRE SSL
    PASSWORD EXPIRE INTERVAL 90 DAY
    FAILED_LOGIN_ATTEMPTS 3 PASSWORD_LOCK_TIME 1;

CREATE USER 'bob_sales'@'localhost'
    IDENTIFIED BY 'S@les!Pass2026'
    PASSWORD EXPIRE INTERVAL 90 DAY
    FAILED_LOGIN_ATTEMPTS 3 PASSWORD_LOCK_TIME 1;

CREATE USER 'carol_analyst'@'localhost'
    IDENTIFIED BY 'An@lyst!2026x'
    PASSWORD EXPIRE INTERVAL 90 DAY
    FAILED_LOGIN_ATTEMPTS 3 PASSWORD_LOCK_TIME 1;

CREATE USER 'dave_auditor'@'localhost'
    IDENTIFIED BY 'Aud!tor#2026x'
    PASSWORD EXPIRE INTERVAL 90 DAY;

GRANT 'db_admin'  TO 'alice_admin'@'localhost';
GRANT 'sales_rep' TO 'bob_sales'@'localhost';
GRANT 'analyst'   TO 'carol_analyst'@'localhost';
GRANT 'auditor'   TO 'dave_auditor'@'localhost';

SET DEFAULT ROLE ALL TO
    'alice_admin'@'localhost', 'bob_sales'@'localhost',
    'carol_analyst'@'localhost', 'dave_auditor'@'localhost';

-- ---------- Step 3: Privileges ----------
GRANT ALL PRIVILEGES ON shop_db.* TO 'db_admin';
GRANT SELECT ON shop_db.audit_log TO 'auditor';

-- ---------- Step 4: Views (masking + row-level security) ----------
CREATE SQL SECURITY DEFINER VIEW v_my_customers AS
SELECT customer_id, full_name, email, phone,
       '**** **** **** ****' AS card_masked
FROM customers
WHERE sales_rep = SUBSTRING_INDEX(USER(), '@', 1);

CREATE SQL SECURITY DEFINER VIEW v_order_stats AS
SELECT order_id, order_date, amount
FROM orders;

GRANT SELECT, UPDATE (phone) ON shop_db.v_my_customers TO 'sales_rep';
GRANT SELECT ON shop_db.v_order_stats TO 'analyst';

-- ---------- Step 5: Encryption + sample data ----------
SET @key = SHA2('replace-with-key-from-vault', 256);

INSERT INTO customers (full_name, email, phone, card_number, sales_rep) VALUES
 ('Ravi Patil',  'ravi@example.com',  '9876543210', AES_ENCRYPT('4111111111111111', @key), 'bob_sales'),
 ('Sneha Kulkarni','sneha@example.com','9123456780', AES_ENCRYPT('5500000000000004', @key), 'bob_sales'),
 ('Amit Shah',   'amit@example.com',  '9988776655', AES_ENCRYPT('340000000000009',  @key), 'other_rep');

INSERT INTO orders (customer_id, amount, order_date) VALUES
 (1, 2500.00, '2026-11-01'),
 (2, 1200.50, '2026-11-10'),
 (3, 899.99,  '2026-11-15');

SET @salt = RANDOM_BYTES(16);
INSERT INTO app_users (username, salt, password_hash)
VALUES ('ravi', @salt, SHA2(CONCAT(HEX(@salt), 'UserPassword!1'), 256));

-- ---------- Step 7: Audit triggers ----------
DELIMITER //
CREATE TRIGGER trg_customers_update
AFTER UPDATE ON customers FOR EACH ROW
BEGIN
    INSERT INTO audit_log (db_user, action, table_name, record_id, old_value, new_value)
    VALUES (USER(), 'UPDATE', 'customers', OLD.customer_id,
            CONCAT('email=', OLD.email, ', phone=', IFNULL(OLD.phone,'')),
            CONCAT('email=', NEW.email, ', phone=', IFNULL(NEW.phone,'')));
END//

CREATE TRIGGER trg_customers_delete
AFTER DELETE ON customers FOR EACH ROW
BEGIN
    INSERT INTO audit_log (db_user, action, table_name, record_id, old_value)
    VALUES (USER(), 'DELETE', 'customers', OLD.customer_id,
            CONCAT('email=', OLD.email));
END//
DELIMITER ;

-- ---------- Step 8: Prepared statement demo ----------
PREPARE stmt FROM 'SELECT customer_id, full_name FROM customers WHERE email = ?';
SET @e = 'ravi@example.com';
EXECUTE stmt USING @e;
DEALLOCATE PREPARE stmt;

-- Done. Verify:
SHOW GRANTS FOR 'bob_sales'@'localhost' USING 'sales_rep';
