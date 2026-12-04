CREATE DATABASE IF NOT EXISTS sqli_lab;
USE sqli_lab;

DROP TABLE IF EXISTS users;
CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(255),
  password VARCHAR(255),
  name VARCHAR(255),
  description VARCHAR(255),
  ROWNUM VARCHAR(255),
  role VARCHAR(255)
);

INSERT INTO users (id, username, password, name, description, ROWNUM, role) VALUES
  (1, 'admin', '123456', 'Administrator', 'seed admin account', 'ROWNUM_1', 'admin'),
  (2, 'x', 'x', 'Mutation Target', 'row used by state-diff payloads', 'ROWNUM_2', 'user'),
  (3, 'alice', 'wonderland', 'Alice', 'ordinary login row', 'ROWNUM_3', 'user'),
  (4, 'bob', 'builder', 'Bob', 'ordinary search row', 'ROWNUM_4', 'user');

DROP TABLE IF EXISTS products;
CREATE TABLE products (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(255),
  description VARCHAR(255),
  username VARCHAR(255),
  password VARCHAR(255),
  table_name VARCHAR(255),
  column_name VARCHAR(255),
  schema_name VARCHAR(255)
);

INSERT INTO products (id, name, description, username, password, table_name, column_name, schema_name) VALUES
  (1, 'demo-product', 'seed product row', 'username_1', 'password_1', 'users', 'username', 'sqli_lab'),
  (2, 'lookup-widget', 'row used by lookup payloads', 'alice', 'wonderland', 'products', 'name', 'sqli_lab');

DROP TABLE IF EXISTS members;
CREATE TABLE members (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(255),
  email VARCHAR(255)
);

INSERT INTO members (id, username, email) VALUES
  (1, 'admin', 'admin@example.test'),
  (2, 'x', NULL);
